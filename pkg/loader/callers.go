package loader

import (
	"bytes"
	"fmt"
	"math"
	"path"
	"slices"
	"strings"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/jrzayev/kubenpu/pkg/bpfutil"
	"golang.org/x/sys/unix"
)

const (
	minCallers    = 4096
	callersPerCPU = 64

	minCgroupPaths    = 1024
	cgroupPathsPerCPU = 16
)

type Callers struct {
	name     string
	entries  *ebpf.Map
	variable string
	value    any
}

func NewCallers() (*Callers, error) {
	return newCallers(bpfMapCallers, minCallers, callersPerCPU, bpfVarKeepCallers, uint8(1))
}

func NewCgroupPaths(cgroupRoot string) (*Callers, error) {
	var root unix.Stat_t
	if err := unix.Stat(cgroupRoot, &root); err != nil {
		return nil, fmt.Errorf("failed to read cgroup root %q: %w", cgroupRoot, err)
	}

	return newCallers(bpfMapCgroupPaths, minCgroupPaths, cgroupPathsPerCPU, bpfVarCgroupRoot, root.Ino)
}

func newCallers(name string, minEntries uint32, entriesPerCPU int, variable string, value any) (*Callers, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock rlimit: %w", err)
	}

	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load bpf spec: %w", err)
	}

	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("failed to count CPUs: %w", err)
	}

	mapSpec := spec.Maps[name]
	mapSpec.MaxEntries = minEntries
	if limit := entriesPerCPU * cpus; limit > 0 && limit <= math.MaxUint32 {
		mapSpec.MaxEntries = max(minEntries, uint32(limit))
	}

	entries, err := ebpf.NewMap(mapSpec)
	if err != nil {
		return nil, fmt.Errorf("failed to create %s map: %w", name, err)
	}

	return &Callers{name: name, entries: entries, variable: variable, value: value}, nil
}

func (c *Callers) LoadOptions(spec *ebpf.CollectionSpec, debug bool) (*ebpf.CollectionOptions, error) {
	opts := bpfutil.LoadOptions(debug)
	if c == nil {
		return opts, nil
	}

	if err := setVariable(spec, c.variable, c.value); err != nil {
		return nil, err
	}
	spec.Maps[c.name].MaxEntries = c.entries.MaxEntries()
	opts.MapReplacements = map[string]*ebpf.Map{c.name: c.entries}

	return opts, nil
}

func (c *Callers) Lookup(cgroupID uint64, tgid uint32) (comm, unit string, ok bool) {
	if c == nil {
		return "", "", false
	}

	var caller bpfCaller
	if err := c.entries.Lookup(&bpfCallerKey{CgroupId: cgroupID, Tgid: tgid}, &caller); err != nil {
		return "", "", false
	}

	return cString((*[unsafe.Sizeof(caller.Comm)]byte)(unsafe.Pointer(&caller.Comm))[:]), cString(caller.Unit[:]), true
}

func (c *Callers) CgroupPath(cgroupID uint64) (string, bool) {
	if c == nil {
		return "", false
	}

	var kept bpfCgroupPath
	if err := c.entries.Lookup(&cgroupID, &kept); err != nil || kept.Size == 0 {
		return "", false
	}

	names := strings.Split(string(kept.Names[:kept.Size-1]), "\x00")
	slices.Reverse(names)

	return path.Join(names...), true
}

func (c *Callers) Close() error {
	if c == nil {
		return nil
	}

	if err := c.entries.Close(); err != nil {
		return fmt.Errorf("failed to close %s map: %w", c.name, err)
	}

	return nil
}

func setVariable(spec *ebpf.CollectionSpec, name string, value any) error {
	v, ok := spec.Variables[name]
	if !ok {
		return fmt.Errorf("%s variable not found in bpf spec", name)
	}

	if err := v.Set(value); err != nil {
		return fmt.Errorf("failed to set %s: %w", name, err)
	}

	return nil
}

func cString(text []byte) string {
	text, _, _ = bytes.Cut(text, []byte{0})

	return string(text)
}
