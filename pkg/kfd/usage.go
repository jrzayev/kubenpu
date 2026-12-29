package kfd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	procDir       = "proc"
	memoryPrefix  = "vram_"
	statsPrefix   = "stats_"
	contextPrefix = "context_"
	busyFile      = "cu_occupancy"
)

var errEnded = errors.New("process ended")

type Sample struct {
	Value uint64
	Err   error
}

type Usage struct {
	Memory map[uint32]Sample
	Busy   map[uint32]Sample
}

func AddSample[K comparable](samples map[K]Sample, key K, sample Sample) {
	old := samples[key]
	if old.Err != nil {
		return
	}

	sample.Value += old.Value
	samples[key] = sample
}

func ReadUsage(path string) (map[uint32]Usage, error) {
	tgids, err := listProcesses(path)
	if err != nil {
		return nil, err
	}

	processes := make(map[uint32]Usage, len(tgids))
	for _, tgid := range tgids {
		usage, _, uerr := readUsage(processPath(path, tgid))
		if errors.Is(uerr, errEnded) {
			continue
		}
		if uerr != nil {
			return nil, uerr
		}
		processes[tgid] = usage
	}

	return processes, nil
}

func processPath(path string, tgid uint32) string {
	return filepath.Join(path, procDir, strconv.FormatUint(uint64(tgid), 10))
}

func listProcesses(path string) ([]uint32, error) {
	entries, err := os.ReadDir(filepath.Join(path, procDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read processes: %w", err)
	}

	tgids := make([]uint32, 0, len(entries))
	for _, entry := range entries {
		if tgid, ok := parseID(entry.Name(), ""); ok {
			tgids = append(tgids, tgid)
		}
	}

	return tgids, nil
}

func readUsage(path string) (Usage, uint64, error) {
	usage := Usage{Memory: make(map[uint32]Sample), Busy: make(map[uint32]Sample)}

	inode, names, err := readDirectory(path)
	if err != nil {
		return Usage{}, 0, err
	}

	var used []string
	for _, name := range names {
		file := filepath.Join(path, name)

		if gpu, ok := parseID(name, memoryPrefix); ok {
			AddSample(usage.Memory, gpu, readSample(file))
			used = append(used, name)
		}
		if gpu, ok := parseID(name, statsPrefix); ok {
			AddSample(usage.Busy, gpu, readSample(filepath.Join(file, busyFile)))
			used = append(used, name)
		}
		if _, ok := parseID(name, contextPrefix); !ok {
			continue
		}

		context, _, cerr := readUsage(file)
		if errors.Is(cerr, errEnded) {
			continue
		}
		if cerr != nil {
			return Usage{}, 0, cerr
		}
		usage.add(context)
	}

	lastInode, lastNames, err := readDirectory(path)
	if err != nil {
		return Usage{}, 0, err
	}
	removed := func(name string) bool { return !slices.Contains(lastNames, name) }
	if lastInode != inode || slices.ContainsFunc(used, removed) {
		return Usage{}, 0, errEnded
	}

	return usage, inode, nil
}

func readDirectory(path string) (uint64, []string, error) {
	inode, err := readInode(path)
	if err != nil {
		return 0, nil, err
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		return 0, nil, readError(path, err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	return inode, names, nil
}

func (u Usage) add(other Usage) {
	for gpu, sample := range other.Memory {
		AddSample(u.Memory, gpu, sample)
	}
	for gpu, sample := range other.Busy {
		AddSample(u.Busy, gpu, sample)
	}
}

func parseID(name, prefix string) (uint32, bool) {
	text, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return 0, false
	}

	id, err := strconv.ParseUint(text, 10, 32)
	return uint32(id), err == nil
}

func readSample(path string) Sample {
	data, err := os.ReadFile(path)
	if err != nil {
		return Sample{Err: err}
	}

	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return Sample{Err: fmt.Errorf("invalid value %q in %s", strings.TrimSpace(string(data)), path)}
	}

	return Sample{Value: value}
}

func readInode(path string) (uint64, error) {
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		return 0, readError(path, err)
	}

	return stat.Ino, nil
}

func readError(path string, err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("%s: %w", path, errEnded)
	}

	return fmt.Errorf("failed to read %s: %w", path, err)
}
