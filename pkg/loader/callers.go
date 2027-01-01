package loader

import (
	"bytes"
	"fmt"
	"math"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/jrzayev/kubenpu/pkg/bpfutil"
)

const (
	minCallers    = 4096
	callersPerCPU = 64
)

type Callers struct {
	entries *ebpf.Map
}

func NewCallers() (*Callers, error) {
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

	callers := spec.Maps[bpfMapCallers]
	callers.MaxEntries = minCallers
	if limit := callersPerCPU * cpus; limit > minCallers && limit <= math.MaxUint32 {
		callers.MaxEntries = uint32(limit)
	}

	entries, err := ebpf.NewMap(callers)
	if err != nil {
		return nil, fmt.Errorf("failed to create caller map: %w", err)
	}

	return &Callers{entries: entries}, nil
}

func (c *Callers) LoadOptions(spec *ebpf.CollectionSpec, debug bool) (*ebpf.CollectionOptions, error) {
	opts := bpfutil.LoadOptions(debug)
	if c == nil {
		return opts, nil
	}

	if err := enable(spec, bpfVarKeepCallers); err != nil {
		return nil, err
	}
	spec.Maps[bpfMapCallers].MaxEntries = c.entries.MaxEntries()
	opts.MapReplacements = map[string]*ebpf.Map{bpfMapCallers: c.entries}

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

func (c *Callers) Close() error {
	if c == nil {
		return nil
	}

	if err := c.entries.Close(); err != nil {
		return fmt.Errorf("failed to close caller map: %w", err)
	}

	return nil
}

func enable(spec *ebpf.CollectionSpec, name string) error {
	v, ok := spec.Variables[name]
	if !ok {
		return fmt.Errorf("%s variable not found in bpf spec", name)
	}

	if err := v.Set(uint8(1)); err != nil {
		return fmt.Errorf("failed to set %s: %w", name, err)
	}

	return nil
}

func cString(text []byte) string {
	text, _, _ = bytes.Cut(text, []byte{0})

	return string(text)
}
