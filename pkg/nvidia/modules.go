package nvidia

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

const (
	handlerRM = iota
	handlerUVM
)

const btfPath = "/sys/kernel/btf"

type handler struct {
	index   int
	ioctl   string
	release string
}

type module struct {
	name     string
	handlers []handler
}

type moduleState struct {
	id        uint64
	users     int
	removable bool
}

var modules = []module{
	{
		name:     "nvidia",
		handlers: []handler{{index: handlerRM, ioctl: "nvidia_unlocked_ioctl", release: "nvidia_close"}},
	},
	{
		name:     "nvidia_uvm",
		handlers: []handler{{index: handlerUVM, ioctl: "uvm_unlocked_ioctl_entry"}},
	},
	{
		name: "nvidia_rs",
		handlers: []handler{
			{index: handlerRM, ioctl: "nv_rs_rmapi_ioctl_entry", release: "nv_rs_rmapi_release_entry"},
			{index: handlerUVM, ioctl: "nv_rs_uvm_ioctl_entry"},
		},
	},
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

func hasModuleBTF(name string) bool {
	_, err := os.Stat(filepath.Join(btfPath, name))
	return err == nil
}

func DriverLoaded(modulePath string) bool {
	for _, m := range modules {
		if _, err := readModule(modulePath, m.name); err == nil {
			return true
		}
	}

	return false
}
