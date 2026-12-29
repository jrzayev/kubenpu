package vfio

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

type Process struct {
	CgroupID uint64
	TGID     uint32
}

type OpenFile struct {
	Process Process
	Major   uint32
	Minor   uint32
}

type Mapping struct {
	Process  Process
	VendorID uint32
	Bytes    uint64
}

type InterruptID struct {
	Eventfd      uint64
	RegisteredNs uint64
}

type Interrupts struct {
	ID         InterruptID
	Process    Process
	PciAddress string
	Count      uint64
	Final      bool

	key bpfVfioInterruptKey
	raw bpfVfioInterruptCount
}

type Tracer struct {
	objs   bpfObjects
	links  []link.Link
	groups map[openfiles.Device]uint32

	closeOnce sync.Once
}

func Hooks() ([]string, error) {
	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load vfio spec: %w", err)
	}

	names := make([]string, 0, len(spec.Programs))
	for _, program := range spec.Programs {
		names = append(names, program.AttachTo)
	}
	slices.Sort(names)

	return slices.Compact(names), nil
}

func New(debug bool) (*Tracer, error) {
	t := &Tracer{groups: make(map[openfiles.Device]uint32)}

	err := loadBpfObjects(&t.objs, collectionOptions(debug))
	if errors.Is(err, ebpf.ErrNotSupported) {
		return nil, fmt.Errorf("failed to load vfio programs, vfio kernel modules must be loaded and need CAP_SYS_ADMIN: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load vfio programs: %w", err)
	}

	return t, nil
}

func collectionOptions(debug bool) *ebpf.CollectionOptions {
	if !debug {
		return nil
	}

	return &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{
			LogLevel:     ebpf.LogLevelInstruction,
			LogSizeStart: 64 * 1024,
		},
	}
}

func (t *Tracer) AddDevice(device discovery.Device, vendorID uint32) error {
	address, err := encodeAddress(device.PciAddress)
	if err != nil {
		return err
	}

	if err = t.objs.VfioGenerations.Put(&address, uint64(0)); err != nil {
		return fmt.Errorf("failed to add vfio device %s: %w", device.PciAddress, err)
	}

	for _, node := range device.Nodes {
		if !node.IsVfioGroup() {
			continue
		}

		key := bpfDeviceKey{Major: node.Major, Minor: node.Minor}
		if err = t.objs.VfioGroups.Put(&key, vendorID); err != nil {
			return fmt.Errorf("failed to add vfio group %s: %w", node.Path, err)
		}
		t.groups[openfiles.Device{Major: node.Major, Minor: node.Minor}] = vendorID
	}

	return nil
}

func (t *Tracer) programs() []*ebpf.Program {
	return []*ebpf.Program{
		t.objs.KubenpuVfioMsihandler,
		t.objs.KubenpuEventfdCtxFdgetExit,
		t.objs.KubenpuVfioSetIrqsExit,
		t.objs.KubenpuVfioSetIrqs,
		t.objs.KubenpuVfioIommuRelease,
		t.objs.KubenpuVfioIommuIoctlExit,
		t.objs.KubenpuVfioGroupRelease,
		t.objs.KubenpuVfioGroupOpenExit,
	}
}

func (t *Tracer) Attach() error {
	if len(t.links) > 0 {
		return errors.New("vfio programs are already attached")
	}

	for _, program := range t.programs() {
		l, err := link.AttachTracing(link.TracingOptions{Program: program})
		if err != nil {
			return fmt.Errorf("failed to attach %s: %w", program, err)
		}
		t.links = append(t.links, l)
	}

	return nil
}

func (t *Tracer) Seed(snapshot func(groups []openfiles.Device) ([]openfiles.Holder, error)) error {
	groups := make([]openfiles.Device, 0, len(t.groups))
	for group := range t.groups {
		groups = append(groups, group)
	}

	holders, err := snapshot(groups)
	if err != nil {
		return err
	}

	seeded, addErr := t.addOpenFiles(holders)
	if len(seeded) == 0 {
		return addErr
	}

	holders, err = snapshot(groups)
	return errors.Join(addErr, err, t.deleteSeeded(closedFiles(seeded, holders)))
}

func (t *Tracer) addOpenFiles(holders []openfiles.Holder) ([]uint64, error) {
	var seeded []uint64

	for _, holder := range holders {
		vendorID, ok := t.groups[openfiles.Device{Major: holder.Major, Minor: holder.Minor}]
		if !ok {
			continue
		}

		file := bpfVfioFile{
			CgroupId: holder.CgroupID,
			Tgid:     holder.TGID,
			Major:    holder.Major,
			Minor:    holder.Minor,
			VendorId: vendorID,
			Seeded:   1,
		}

		err := t.objs.VfioFiles.Update(&holder.File, &file, ebpf.UpdateNoExist)
		if errors.Is(err, ebpf.ErrKeyExist) {
			continue
		}
		if err != nil {
			return seeded, fmt.Errorf("failed to add open vfio group %d:%d: %w", holder.Major, holder.Minor, err)
		}
		seeded = append(seeded, holder.File)
	}

	return seeded, nil
}

func closedFiles(seeded []uint64, holders []openfiles.Holder) []uint64 {
	open := make(map[uint64]struct{}, len(holders))
	for _, holder := range holders {
		open[holder.File] = struct{}{}
	}

	return slices.DeleteFunc(slices.Clone(seeded), func(file uint64) bool {
		_, ok := open[file]
		return ok
	})
}

func (t *Tracer) deleteSeeded(files []uint64) error {
	var errs []error

	for _, file := range files {
		var current bpfVfioFile

		err := t.objs.VfioFiles.Lookup(&file, &current)
		if err == nil && current.Seeded != 0 {
			err = t.objs.VfioFiles.Delete(&file)
		}
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("failed to delete closed vfio group %d:%d: %w", current.Major, current.Minor, err))
		}
	}

	return errors.Join(errs...)
}

func (t *Tracer) OpenFiles() ([]OpenFile, error) {
	var files []OpenFile
	var key uint64
	var raw bpfVfioFile

	iter := t.objs.VfioFiles.Iterate()
	for iter.Next(&key, &raw) {
		files = append(files, OpenFile{
			Process: Process{CgroupID: raw.CgroupId, TGID: raw.Tgid},
			Major:   raw.Major,
			Minor:   raw.Minor,
		})
	}

	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to read open vfio groups: %w", err)
	}

	return files, nil
}

func (t *Tracer) Mappings() ([]Mapping, error) {
	var mappings []Mapping
	var key uint64
	var raw bpfVfioMapping

	iter := t.objs.VfioMappings.Iterate()
	for iter.Next(&key, &raw) {
		mapping := Mapping{
			Process:  Process{CgroupID: raw.CgroupId, TGID: raw.Tgid},
			VendorID: raw.VendorId,
		}
		if raw.MappedBytes <= math.MaxInt64 {
			mapping.Bytes = raw.MappedBytes
		}
		mappings = append(mappings, mapping)
	}

	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to read vfio mappings: %w", err)
	}

	return mappings, nil
}

func (t *Tracer) Interrupts() ([]Interrupts, error) {
	generations := make(map[bpfVfioPciAddress]uint64)
	var address bpfVfioPciAddress
	var generation uint64

	iter := t.objs.VfioGenerations.Iterate()
	for iter.Next(&address, &generation) {
		generations[address] = generation
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to read vfio devices: %w", err)
	}

	var interrupts []Interrupts
	var key bpfVfioInterruptKey
	var raw bpfVfioInterruptCount

	iter = t.objs.VfioInterrupts.Iterate()
	for iter.Next(&key, &raw) {
		interrupts = append(interrupts, Interrupts{
			ID:         InterruptID{Eventfd: key.Eventfd, RegisteredNs: raw.RegisteredNs},
			Process:    Process{CgroupID: raw.CgroupId, TGID: raw.Tgid},
			PciAddress: decodeAddress(raw.Address),
			Count:      raw.Count,
			Final:      key.RetiredNs != 0 || raw.Generation < generations[raw.Address],
			key:        key,
			raw:        raw,
		})
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to read vfio interrupts: %w", err)
	}

	return interrupts, nil
}

func (t *Tracer) DeleteInterrupts(i Interrupts) (bool, error) {
	var last bpfVfioInterruptCount

	err := t.objs.VfioInterrupts.LookupAndDelete(&i.key, &last)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to delete vfio interrupts: %w", err)
	}

	if last == i.raw {
		return true, nil
	}

	key := i.key
	err = t.objs.VfioInterrupts.Update(&key, &last, ebpf.UpdateNoExist)
	if errors.Is(err, ebpf.ErrKeyExist) {
		key.RetiredNs = last.RegisteredNs
		err = t.objs.VfioInterrupts.Update(&key, &last, ebpf.UpdateNoExist)
	}
	if err != nil {
		return false, fmt.Errorf("failed to restore vfio interrupts: %w", err)
	}

	return false, nil
}

func encodeAddress(address string) (bpfVfioPciAddress, error) {
	var encoded bpfVfioPciAddress

	if address == "" || len(address) >= len(encoded.Name) {
		return bpfVfioPciAddress{}, fmt.Errorf("invalid PCI address %q", address)
	}

	for i, c := range []byte(address) {
		if c > math.MaxInt8 {
			return bpfVfioPciAddress{}, fmt.Errorf("invalid PCI address %q", address)
		}
		encoded.Name[i] = int8(c)
	}

	return encoded, nil
}

func decodeAddress(address bpfVfioPciAddress) string {
	name := make([]byte, 0, len(address.Name))
	for _, c := range address.Name {
		if c <= 0 {
			break
		}
		name = append(name, byte(c))
	}

	return string(name)
}

func (t *Tracer) SkippedEvents() (uint64, error) {
	var total uint64

	for _, program := range t.programs() {
		stats, err := program.Stats()
		if err != nil {
			return 0, fmt.Errorf("read vfio program stats: %w", err)
		}
		total += stats.RecursionMisses
	}

	return total, nil
}

func (t *Tracer) DroppedEvents() (uint64, error) {
	var perCPU []uint64

	key := uint32(0)
	if err := t.objs.VfioDropped.Lookup(&key, &perCPU); err != nil {
		return 0, fmt.Errorf("read dropped vfio counter: %w", err)
	}

	var total uint64
	for _, v := range perCPU {
		total += v
	}

	return total, nil
}

func (t *Tracer) Close() error {
	var errs []error

	t.closeOnce.Do(func() {
		for _, l := range t.links {
			if err := l.Close(); err != nil {
				errs = append(errs, fmt.Errorf("failed to close vfio hook: %w", err))
			}
		}

		if err := t.objs.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close vfio bpf objects: %w", err))
		}
	})

	return errors.Join(errs...)
}
