package vfio

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/jrzayev/kubenpu/pkg/bpfutil"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

const (
	procIrqPath   = "/proc/irq"
	unknownVector = "unknown"
)

var vectorPattern = regexp.MustCompile(`^vfio-msix?\[([0-9]+)]`)

type Process struct {
	CgroupID uint64
	TGID     uint32
}

type OpenFile struct {
	Process Process
	Major   uint32
	Minor   uint32
	Seeded  bool
}

type Mapping struct {
	Process  Process
	VendorID uint32
	Bytes    uint64
	Seeded   bool
}

type InterruptID struct {
	Eventfd      uint64
	RegisteredNs uint64
	Irq          uint32
}

type Interrupts struct {
	ID         InterruptID
	Process    Process
	PciAddress string
	Vector     string
	Count      uint64
	Final      bool

	key bpfVfioInterruptKey
	raw bpfVfioInterruptCount
}

type groupInfo struct {
	number   string
	vendorID uint32
}

type Tracer struct {
	objs    bpfObjects
	links   []link.Link
	groups  map[openfiles.Device]groupInfo
	devices []discovery.Device
	irqPath string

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
	t := &Tracer{groups: make(map[openfiles.Device]groupInfo), irqPath: procIrqPath}

	err := loadBpfObjects(&t.objs, bpfutil.LoadOptions(debug))
	if errors.Is(err, ebpf.ErrNotSupported) {
		return nil, fmt.Errorf("failed to load vfio programs, vfio kernel modules must be loaded and need CAP_SYS_ADMIN: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load vfio programs: %w", err)
	}

	return t, nil
}

func (t *Tracer) AddDevice(device discovery.Device, vendorID uint32) error {
	address, err := encodeAddress(device.PciAddress)
	if err != nil {
		return err
	}

	if err = t.objs.VfioGenerations.Put(&address, uint64(0)); err != nil {
		return fmt.Errorf("failed to add vfio device %s: %w", device.PciAddress, err)
	}
	t.devices = append(t.devices, device)

	for _, node := range device.Nodes {
		if !node.IsVfioGroup() {
			continue
		}

		key := bpfDeviceKey{Major: node.Major, Minor: node.Minor}
		if err = t.objs.VfioGroups.Put(&key, vendorID); err != nil {
			return fmt.Errorf("failed to add vfio group %s: %w", node.Path, err)
		}
		t.groups[openfiles.Device{Major: node.Major, Minor: node.Minor}] = groupInfo{
			number:   filepath.Base(node.Path),
			vendorID: vendorID,
		}
	}

	return nil
}

func (t *Tracer) programs() []*ebpf.Program {
	return []*ebpf.Program{
		t.objs.KubenpuVfioMsihandler,
		t.objs.KubenpuRequestThreadedIrq,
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
	irqs, irqErr := t.addIrqs(seeded)

	holders, err = snapshot(groups)
	return errors.Join(addErr, irqErr, err, t.deleteSeeded(closedFiles(seeded, holders)), t.deleteClosedIrqs(irqs))
}

func (t *Tracer) addOpenFiles(holders []openfiles.Holder) ([]openfiles.Holder, error) {
	var seeded []openfiles.Holder

	for _, holder := range holders {
		group, ok := t.groups[openfiles.Device{Major: holder.Major, Minor: holder.Minor}]
		if !ok {
			continue
		}

		file := bpfVfioFile{
			CgroupId: holder.CgroupID,
			Tgid:     holder.TGID,
			Major:    holder.Major,
			Minor:    holder.Minor,
			VendorId: group.vendorID,
			Seeded:   1,
		}

		err := t.objs.VfioFiles.Update(&holder.File, &file, ebpf.UpdateNoExist)
		if errors.Is(err, ebpf.ErrKeyExist) {
			continue
		}
		if err != nil {
			return seeded, fmt.Errorf("failed to add open vfio group %d:%d: %w", holder.Major, holder.Minor, err)
		}
		seeded = append(seeded, holder)
	}

	return seeded, nil
}

func (t *Tracer) addIrqs(seeded []openfiles.Holder) (map[uint64][]uint32, error) {
	irqs := make(map[uint64][]uint32, len(seeded))
	var errs []error

	for _, device := range t.devices {
		number, err := discovery.ReadIommuGroup(device.SysfsPath)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to read IOMMU group of %s: %w", device.PciAddress, err))
			continue
		}

		for _, holder := range seeded {
			if t.groups[openfiles.Device{Major: holder.Major, Minor: holder.Minor}].number != number {
				continue
			}

			added, err := t.addDeviceIrqs(device, holder)
			irqs[holder.File] = append(irqs[holder.File], added...)
			errs = append(errs, err)
		}
	}

	return irqs, errors.Join(errs...)
}

func (t *Tracer) addDeviceIrqs(device discovery.Device, holder openfiles.Holder) ([]uint32, error) {
	address, err := encodeAddress(device.PciAddress)
	if err != nil {
		return nil, err
	}

	irqs, err := discovery.ReadMsiIrqs(device.SysfsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read interrupts of %s: %w", device.PciAddress, err)
	}

	added := make([]uint32, 0, len(irqs))
	var nameErr error
	for _, irq := range irqs {
		count := bpfVfioInterruptCount{CgroupId: holder.CgroupID, Tgid: holder.TGID, Address: address}

		name, err := discovery.ReadIrqHandler(t.irqPath, irq)
		if err != nil {
			nameErr = fmt.Errorf("failed to read interrupt names of %s: %w", device.PciAddress, err)
		}
		if vector, ok := strings.CutSuffix(name, "("+device.PciAddress+")"); ok {
			encodeText(count.Vector[:], vector)
		}

		if err = t.objs.VfioIrqs.Put(&irq, &count); err != nil {
			return added, errors.Join(nameErr, fmt.Errorf("failed to add interrupt %d of %s: %w", irq, device.PciAddress, err))
		}
		added = append(added, irq)
	}

	return added, nameErr
}

func closedFiles(seeded, holders []openfiles.Holder) []openfiles.Holder {
	open := make(map[uint64]struct{}, len(holders))
	for _, holder := range holders {
		open[holder.File] = struct{}{}
	}

	return slices.DeleteFunc(slices.Clone(seeded), func(holder openfiles.Holder) bool {
		_, ok := open[holder.File]
		return ok
	})
}

func (t *Tracer) deleteSeeded(closed []openfiles.Holder) error {
	var errs []error

	for _, holder := range closed {
		var current bpfVfioFile

		err := t.objs.VfioFiles.Lookup(&holder.File, &current)
		if err == nil && current.Seeded != 0 {
			err = t.objs.VfioFiles.Delete(&holder.File)
		}
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("failed to delete closed vfio group %d:%d: %w", holder.Major, holder.Minor, err))
		}
	}

	return errors.Join(errs...)
}

func (t *Tracer) deleteClosedIrqs(irqs map[uint64][]uint32) error {
	var errs []error

	for file, numbers := range irqs {
		var current bpfVfioFile

		err := t.objs.VfioFiles.Lookup(&file, &current)
		if err == nil && current.Seeded != 0 {
			continue
		}
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("failed to read open vfio group: %w", err))
		}

		for _, irq := range numbers {
			_, err = t.deleteIrq(irq)
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func (t *Tracer) deleteIrq(irq uint32) (bool, error) {
	err := t.objs.VfioIrqs.Delete(&irq)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to delete vfio interrupt %d: %w", irq, err)
	}

	return true, nil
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
			Seeded:  raw.Seeded != 0,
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
			Seeded:   raw.Seeded != 0,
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
	var irq uint32
	var raw bpfVfioInterruptCount

	iter = t.objs.VfioInterrupts.Iterate()
	for iter.Next(&key, &raw) {
		entry := newInterrupts(raw, generations)
		entry.ID = InterruptID{Eventfd: key.Eventfd, RegisteredNs: raw.RegisteredNs, Irq: key.Irq}
		entry.Final = entry.Final || key.RetiredNs != 0
		entry.key = key
		interrupts = append(interrupts, entry)
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to read vfio interrupts: %w", err)
	}

	iter = t.objs.VfioIrqs.Iterate()
	for iter.Next(&irq, &raw) {
		entry := newInterrupts(raw, generations)
		entry.ID = InterruptID{Irq: irq}
		interrupts = append(interrupts, entry)
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to read vfio interrupts by number: %w", err)
	}

	return interrupts, nil
}

func newInterrupts(raw bpfVfioInterruptCount, generations map[bpfVfioPciAddress]uint64) Interrupts {
	return Interrupts{
		Process:    Process{CgroupID: raw.CgroupId, TGID: raw.Tgid},
		PciAddress: decodeText(raw.Address.Name[:]),
		Vector:     vectorNumber(decodeText(raw.Vector[:])),
		Count:      raw.Count,
		Final:      raw.Generation < generations[raw.Address],
		raw:        raw,
	}
}

func vectorNumber(name string) string {
	match := vectorPattern.FindStringSubmatch(name)
	if match == nil {
		return unknownVector
	}

	return match[1]
}

func (t *Tracer) DeleteInterrupts(i Interrupts) (bool, error) {
	if i.ID.Eventfd == 0 {
		return t.deleteIrq(i.ID.Irq)
	}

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

	if !encodeText(encoded.Name[:], address) {
		return bpfVfioPciAddress{}, fmt.Errorf("invalid PCI address %q", address)
	}

	return encoded, nil
}

func encodeText(encoded []int8, text string) bool {
	if text == "" || len(text) >= len(encoded) {
		return false
	}

	for i, c := range []byte(text) {
		if c > math.MaxInt8 {
			return false
		}
		encoded[i] = int8(c)
	}

	return true
}

func decodeText(encoded []int8) string {
	text := make([]byte, 0, len(encoded))
	for _, c := range encoded {
		if c <= 0 {
			break
		}
		text = append(text, byte(c))
	}

	return string(text)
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
	total, err := bpfutil.SumPerCPU(t.objs.VfioDropped, 0)
	if err != nil {
		return 0, fmt.Errorf("read dropped vfio counter: %w", err)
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
