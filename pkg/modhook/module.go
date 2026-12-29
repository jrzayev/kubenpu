package modhook

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type HookType uint32

const (
	HookNone HookType = iota
	HookFentry
	HookKprobe
)

const maxHandlers = 2

type Handler struct {
	Index          int
	Ioctl          string
	Program        string
	Release        string
	ReleaseProgram string
}

type Module struct {
	Name     string
	Handlers []Handler
}

type moduleState struct {
	id        uint64
	users     int
	removable bool
	builtIn   bool
}

func (h HookType) String() string {
	switch h {
	case HookFentry:
		return "fentry"
	case HookKprobe:
		return "kprobe"
	}

	return "none"
}

func Loaded(modulePath string, modules []Module) bool {
	for _, m := range modules {
		if _, err := readModule(modulePath, m.Name); err == nil {
			return true
		}
	}

	return false
}

func readModule(modulePath, name string) (moduleState, error) {
	path := filepath.Join(modulePath, name)

	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return moduleState{}, fmt.Errorf("failed to read module %s: %w", name, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return moduleState{}, fmt.Errorf("%s is not a module: %w", path, fs.ErrNotExist)
	}

	status, err := os.ReadFile(filepath.Join(path, "initstate"))
	if errors.Is(err, fs.ErrNotExist) && isBuiltIn(path) {
		return moduleState{id: stat.Ino, builtIn: true}, nil
	}
	if err != nil {
		return moduleState{}, fmt.Errorf("failed to read module %s: %w", name, err)
	}
	if strings.TrimSpace(string(status)) != "live" {
		return moduleState{}, fmt.Errorf("module %s is not live: %w", name, fs.ErrNotExist)
	}

	state := moduleState{id: stat.Ino}

	data, err := os.ReadFile(filepath.Join(path, "refcnt"))
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return moduleState{}, fmt.Errorf("failed to read module %s: %w", name, err)
	}

	references, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return moduleState{}, fmt.Errorf("invalid reference count of module %s: %w", name, err)
	}

	holders, err := os.ReadDir(filepath.Join(path, "holders"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return moduleState{}, fmt.Errorf("failed to read module %s: %w", name, err)
	}

	state.users = references - len(holders)
	state.removable = true
	return state, nil
}

func isBuiltIn(path string) bool {
	if _, err := os.Stat(filepath.Join(path, "parameters")); err != nil {
		return false
	}

	_, err := os.Stat(filepath.Join(path, "holders"))
	return errors.Is(err, fs.ErrNotExist)
}
