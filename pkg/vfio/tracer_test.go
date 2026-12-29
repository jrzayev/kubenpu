package vfio

import (
	"cmp"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

const testAddress = "0000:00:03.0"

var testGroup = openfiles.Device{Major: 240, Minor: 7}

func fakeSysfs(t *testing.T, group string, irqs ...string) string {
	t.Helper()

	path := t.TempDir()
	if err := os.Symlink("../../../kernel/iommu_groups/"+group, filepath.Join(path, "iommu_group")); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	if len(irqs) == 0 {
		return path
	}

	if err := os.Mkdir(filepath.Join(path, "msi_irqs"), 0o755); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	for _, irq := range irqs {
		if err := os.WriteFile(filepath.Join(path, "msi_irqs", irq), []byte("msi\n"), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}

	return path
}

func testDevice(t *testing.T, irqs ...string) discovery.Device {
	t.Helper()

	return discovery.Device{
		DriverName: "vfio-pci",
		SysfsPath:  fakeSysfs(t, "7", irqs...),
		PciAddress: testAddress,
		Nodes: []discovery.Node{
			{Major: testGroup.Major, Minor: testGroup.Minor, Path: "/dev/vfio/7"},
			{Major: 241, Minor: 0, Path: "/dev/vfio/devices/vfio0"},
		},
	}
}

func newMapsTracer(t *testing.T, devices ...discovery.Device) *Tracer {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("requires root to create eBPF maps")
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}
	spec.Programs = nil

	tracer := &Tracer{groups: make(map[openfiles.Device]groupInfo)}
	if err = spec.LoadAndAssign(&tracer.objs.bpfMaps, nil); err != nil {
		t.Fatalf("LoadAndAssign() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := tracer.objs.bpfMaps.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	if len(devices) == 0 {
		devices = []discovery.Device{testDevice(t)}
	}
	for _, device := range devices {
		if err = tracer.AddDevice(device, 3); err != nil {
			t.Fatalf("AddDevice() error = %v", err)
		}
	}

	return tracer
}

func testInterrupts(t *testing.T, tgid uint32, registeredNs, count uint64) bpfVfioInterruptCount {
	t.Helper()

	address, err := encodeAddress(testAddress)
	if err != nil {
		t.Fatalf("encodeAddress() error = %v", err)
	}

	return bpfVfioInterruptCount{
		Count:        count,
		CgroupId:     100,
		RegisteredNs: registeredNs,
		Tgid:         tgid,
		Address:      address,
	}
}

func readInterrupts(t *testing.T, tracer *Tracer) []Interrupts {
	t.Helper()

	interrupts, err := tracer.Interrupts()
	if err != nil {
		t.Fatalf("Interrupts() error = %v", err)
	}

	slices.SortFunc(interrupts, func(a, b Interrupts) int {
		return cmp.Or(cmp.Compare(a.ID.Irq, b.ID.Irq), cmp.Compare(a.ID.RegisteredNs, b.ID.RegisteredNs))
	})

	return interrupts
}

func irqAddresses(t *testing.T, tracer *Tracer) map[uint32]string {
	t.Helper()

	addresses := make(map[uint32]string)
	for _, entry := range readInterrupts(t, tracer) {
		if entry.ID.Irq != 0 {
			addresses[entry.ID.Irq] = entry.PciAddress
		}
	}

	return addresses
}

func openTGIDs(t *testing.T, tracer *Tracer) []uint32 {
	t.Helper()

	files, err := tracer.OpenFiles()
	if err != nil {
		t.Fatalf("OpenFiles() error = %v", err)
	}

	tgids := make([]uint32, 0, len(files))
	for _, file := range files {
		tgids = append(tgids, file.Process.TGID)
	}
	slices.Sort(tgids)

	return tgids
}

func TestBPFTypeSizes(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"device_key", unsafe.Sizeof(bpfDeviceKey{}), 8},
		{"vfio_file", unsafe.Sizeof(bpfVfioFile{}), 32},
		{"vfio_mapping", unsafe.Sizeof(bpfVfioMapping{}), 32},
		{"vfio_pci_address", unsafe.Sizeof(bpfVfioPciAddress{}), 20},
		{"vfio_interrupt_key", unsafe.Sizeof(bpfVfioInterruptKey{}), 16},
		{"vfio_interrupt_count", unsafe.Sizeof(bpfVfioInterruptCount{}), 56},
	}

	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("sizeof(%s) = %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}

func TestHooks(t *testing.T) {
	got, err := Hooks()
	if err != nil {
		t.Fatalf("Hooks() error = %v", err)
	}

	want := []string{
		"eventfd_ctx_fdget",
		"vfio_group_fops_open",
		"vfio_group_fops_release",
		"vfio_iommu_type1_ioctl",
		"vfio_iommu_type1_release",
		"vfio_msihandler",
		"vfio_pci_set_irqs_ioctl",
	}
	if !slices.Equal(got, want) {
		t.Errorf("Hooks() = %v, want %v", got, want)
	}
}

func TestAddress(t *testing.T) {
	for _, address := range []string{testAddress, "10000:e1:00.0"} {
		encoded, err := encodeAddress(address)
		if err != nil {
			t.Fatalf("encodeAddress(%q) error = %v", address, err)
		}

		if got := decodeAddress(encoded); got != address {
			t.Errorf("decodeAddress(encodeAddress(%q)) = %q", address, got)
		}
	}

	for _, address := range []string{"", strings.Repeat("0", 20), "0000:00:03.\xff"} {
		if _, err := encodeAddress(address); err == nil {
			t.Errorf("encodeAddress(%q) error = nil, want error", address)
		}
	}
}

func TestClosedFiles(t *testing.T) {
	seeded := []openfiles.Holder{{File: 1}, {File: 2}, {File: 3}}

	got := closedFiles(seeded, []openfiles.Holder{{File: 3}, {File: 1}, {File: 9}})
	if want := seeded[1:2]; !slices.Equal(got, want) {
		t.Errorf("closedFiles() = %v, want %v", got, want)
	}

	if got := closedFiles(seeded, nil); !slices.Equal(got, seeded) {
		t.Errorf("closedFiles(no holders) = %v, want %v", got, seeded)
	}
}

func TestCloseWithoutLoad(t *testing.T) {
	tracer := &Tracer{}

	if err := tracer.Close(); err != nil {
		t.Errorf("Close() error = %v, want nil", err)
	}

	if err := tracer.Close(); err != nil {
		t.Errorf("second Close() error = %v, want nil", err)
	}
}

func TestAddDeviceInvalidAddress(t *testing.T) {
	tracer := newMapsTracer(t)

	if err := tracer.AddDevice(discovery.Device{PciAddress: strings.Repeat("0", 20)}, 1); err == nil {
		t.Error("AddDevice() error = nil, want error")
	}
}

func TestSeed(t *testing.T) {
	const (
		stays = iota + 1
		closedBeforeInsert
		alreadyTracked
		reopened
	)

	tracer := newMapsTracer(t)

	holder := func(file uint64) openfiles.Holder {
		return openfiles.Holder{File: file, CgroupID: 100, TGID: uint32(file), Major: testGroup.Major, Minor: testGroup.Minor}
	}
	hooked := func(file uint64, tgid uint32) {
		value := bpfVfioFile{CgroupId: 100, Tgid: tgid, Major: testGroup.Major, Minor: testGroup.Minor, VendorId: 3}
		if err := tracer.objs.VfioFiles.Put(&file, &value); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
	}

	hooked(alreadyTracked, 30)

	calls := 0
	err := tracer.Seed(func(groups []openfiles.Device) ([]openfiles.Holder, error) {
		if !slices.Equal(groups, []openfiles.Device{testGroup}) {
			t.Errorf("snapshot groups = %v, want %v", groups, testGroup)
		}

		calls++
		if calls == 1 {
			other := holder(9)
			other.Major++
			return []openfiles.Holder{holder(stays), holder(closedBeforeInsert), holder(alreadyTracked), holder(reopened), other}, nil
		}

		hooked(reopened, 40)
		return []openfiles.Holder{holder(stays), holder(alreadyTracked)}, nil
	})
	if err != nil {
		t.Fatalf("Seed() error = %v", err)
	}

	if calls != 2 {
		t.Errorf("snapshot called %d times, want 2", calls)
	}

	if got, want := openTGIDs(t, tracer), []uint32{stays, 30, 40}; !slices.Equal(got, want) {
		t.Errorf("open tgids = %v, want %v", got, want)
	}
}

func TestSeedErrors(t *testing.T) {
	errSnapshot := errors.New("snapshot failed")

	for failAt := 1; failAt <= 2; failAt++ {
		tracer := newMapsTracer(t)

		calls := 0
		err := tracer.Seed(func([]openfiles.Device) ([]openfiles.Holder, error) {
			calls++
			if calls == failAt {
				return nil, errSnapshot
			}
			return []openfiles.Holder{{File: 1, TGID: 1, Major: testGroup.Major, Minor: testGroup.Minor}}, nil
		})
		if !errors.Is(err, errSnapshot) {
			t.Errorf("fail at %d: Seed() error = %v, want %v", failAt, err, errSnapshot)
		}

		if got := openTGIDs(t, tracer); len(got) != 0 {
			t.Errorf("fail at %d: open tgids = %v, want none", failAt, got)
		}
	}
}

func TestSeedIrqs(t *testing.T) {
	const (
		secondAddress = "0000:00:03.1"
		otherAddress  = "0000:00:05.0"
	)

	otherGroup := openfiles.Device{Major: testGroup.Major, Minor: 8}
	tracer := newMapsTracer(t,
		testDevice(t, "50", "51"),
		discovery.Device{PciAddress: secondAddress, SysfsPath: fakeSysfs(t, "7", "60")},
		discovery.Device{PciAddress: "0000:00:03.2", SysfsPath: fakeSysfs(t, "7")},
		discovery.Device{PciAddress: otherAddress, SysfsPath: fakeSysfs(t, "8", "70"), Nodes: []discovery.Node{
			{Major: otherGroup.Major, Minor: otherGroup.Minor, Path: "/dev/vfio/8"},
		}},
	)

	holders := []openfiles.Holder{{File: 1, CgroupID: 100, TGID: 42, Major: testGroup.Major, Minor: testGroup.Minor}}
	if err := tracer.Seed(func([]openfiles.Device) ([]openfiles.Holder, error) { return holders, nil }); err != nil {
		t.Fatalf("Seed() error = %v", err)
	}

	want := map[uint32]string{50: testAddress, 51: testAddress, 60: secondAddress}
	if got := irqAddresses(t, tracer); !maps.Equal(got, want) {
		t.Errorf("interrupt numbers = %v, want %v", got, want)
	}

	for _, entry := range readInterrupts(t, tracer) {
		if entry.Process != (Process{CgroupID: 100, TGID: 42}) || entry.Count != 0 || entry.Final {
			t.Errorf("interrupt %d = %+v, want an active entry of the holder without a count", entry.ID.Irq, entry)
		}
	}

	files, err := tracer.OpenFiles()
	if err != nil {
		t.Fatalf("OpenFiles() error = %v", err)
	}
	if len(files) != 1 || !files[0].Seeded {
		t.Errorf("OpenFiles() = %+v, want one seeded file", files)
	}
}

func TestSeedIrqsOfClosedHolder(t *testing.T) {
	const file = uint64(1)
	holder := openfiles.Holder{File: file, CgroupID: 100, TGID: 42, Major: testGroup.Major, Minor: testGroup.Minor}
	errSnapshot := errors.New("snapshot failed")

	put := func(t *testing.T, tracer *Tracer) {
		t.Helper()

		key, value := file, bpfVfioFile{CgroupId: 200, Tgid: 43, Major: testGroup.Major, Minor: testGroup.Minor, VendorId: 3}
		if err := tracer.objs.VfioFiles.Put(&key, &value); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
	}

	tests := []struct {
		name    string
		before  func(*testing.T, *Tracer)
		during  func(*testing.T, *Tracer)
		holders []openfiles.Holder
		err     error
	}{
		{name: "closed"},
		{name: "second snapshot failed", err: errSnapshot},
		{name: "opened by another process with the same file pointer", during: put, holders: []openfiles.Holder{holder}},
		{name: "opened after the hooks were attached", before: put, holders: []openfiles.Holder{holder}},
		{name: "closed after the second snapshot", holders: []openfiles.Holder{holder}, during: func(t *testing.T, tracer *Tracer) {
			key := file
			if err := tracer.objs.VfioFiles.Delete(&key); err != nil {
				t.Fatalf("Delete() error = %v", err)
			}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tracer := newMapsTracer(t, testDevice(t, "50", "51"))
			if tt.before != nil {
				tt.before(t, tracer)
			}

			calls := 0
			err := tracer.Seed(func([]openfiles.Device) ([]openfiles.Holder, error) {
				calls++
				if calls == 1 {
					return []openfiles.Holder{holder}, nil
				}

				if got := irqAddresses(t, tracer); len(got) != 2 {
					t.Errorf("interrupt numbers before the second snapshot = %v, want 2", got)
				}
				if tt.during != nil {
					tt.during(t, tracer)
				}
				return tt.holders, tt.err
			})
			if !errors.Is(err, tt.err) {
				t.Errorf("Seed() error = %v, want %v", err, tt.err)
			}

			if got := irqAddresses(t, tracer); len(got) != 0 {
				t.Errorf("interrupt numbers = %v, want none", got)
			}
		})
	}
}

func TestSeededIrqsAfterClose(t *testing.T) {
	second := testDevice(t, "60")
	second.PciAddress = "0000:00:05.0"
	second.Nodes = nil
	tracer := newMapsTracer(t, testDevice(t, "50", "51"), second)

	holders := []openfiles.Holder{{File: 1, CgroupID: 100, TGID: 42, Major: testGroup.Major, Minor: testGroup.Minor}}
	if err := tracer.Seed(func([]openfiles.Device) ([]openfiles.Holder, error) { return holders, nil }); err != nil {
		t.Fatalf("Seed() error = %v", err)
	}

	address, err := encodeAddress(testAddress)
	if err != nil {
		t.Fatalf("encodeAddress() error = %v", err)
	}
	irq, last := uint32(50), testInterrupts(t, 42, 0, 9)
	if err = tracer.objs.VfioIrqs.Put(&irq, &last); err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	if err = tracer.objs.VfioGenerations.Put(&address, uint64(1)); err != nil {
		t.Fatalf("Put() error = %v", err)
	}

	interrupts := readInterrupts(t, tracer)
	if len(interrupts) != 3 || interrupts[0].Count != 9 {
		t.Fatalf("Interrupts() = %+v, want 3 entries, the first with 9 interrupts", interrupts)
	}

	for _, entry := range interrupts {
		if want := entry.PciAddress == testAddress; entry.Final != want {
			t.Errorf("interrupt %d: Final = %v, want %v", entry.ID.Irq, entry.Final, want)
		}
		if !entry.Final {
			continue
		}

		for _, want := range []bool{true, false} {
			deleted, derr := tracer.DeleteInterrupts(entry)
			if derr != nil || deleted != want {
				t.Errorf("DeleteInterrupts(%d) = %v, %v, want %v, nil", entry.ID.Irq, deleted, derr, want)
			}
		}
	}

	if got, want := irqAddresses(t, tracer), map[uint32]string{60: second.PciAddress}; !maps.Equal(got, want) {
		t.Errorf("interrupt numbers = %v, want %v", got, want)
	}
}

func TestSeedInvalidIrq(t *testing.T) {
	tracer := newMapsTracer(t, testDevice(t, "power"))
	holders := []openfiles.Holder{{File: 1, TGID: 42, Major: testGroup.Major, Minor: testGroup.Minor}}

	if err := tracer.Seed(func([]openfiles.Device) ([]openfiles.Holder, error) { return holders, nil }); err == nil {
		t.Error("Seed() error = nil, want error")
	}

	if got := openTGIDs(t, tracer); !slices.Equal(got, []uint32{42}) {
		t.Errorf("open tgids = %v, want [42]", got)
	}
}

func TestInterruptHandler(t *testing.T) {
	const (
		irq     = 2
		eventfd = 3
	)

	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}
	program := spec.Programs[bpfProgKubenpuVfioMsihandler]
	program.AttachTo = "bpf_fentry_test2"
	spec.Programs = map[string]*ebpf.ProgramSpec{bpfProgKubenpuVfioMsihandler: program}

	tests := []struct {
		name        string
		eventfd     bool
		disabled    bool
		irq         bool
		generation  uint64
		wantEventfd uint64
		wantIrq     uint64
	}{
		{name: "nothing is known"},
		{name: "eventfd is known", eventfd: true, wantEventfd: 1},
		{name: "eventfd of disabled interrupts", eventfd: true, disabled: true, generation: 1},
		{name: "only the interrupt number is known", irq: true, wantIrq: 1},
		{name: "both are known", eventfd: true, irq: true, wantEventfd: 1},
		{name: "interrupts were disabled since the start", irq: true, generation: 1},
		{name: "interrupts were set again", eventfd: true, irq: true, generation: 1, wantEventfd: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var objs struct {
				bpfMaps
				Handler *ebpf.Program `ebpf:"kubenpu_vfio_msihandler"`
			}
			err := spec.LoadAndAssign(&objs, nil)
			if errors.Is(err, ebpf.ErrNotSupported) {
				t.Skipf("requires fentry: %v", err)
			}
			if err != nil {
				t.Fatalf("LoadAndAssign() error = %v", err)
			}
			defer objs.Close()
			defer objs.Handler.Close()

			address, err := encodeAddress(testAddress)
			if err != nil {
				t.Fatalf("encodeAddress() error = %v", err)
			}
			if err = objs.VfioGenerations.Put(&address, tt.generation); err != nil {
				t.Fatalf("Put() error = %v", err)
			}

			count := bpfVfioInterruptCount{Tgid: 42, Address: address}
			number := uint32(irq)
			if tt.irq {
				if err = objs.VfioIrqs.Put(&number, &count); err != nil {
					t.Fatalf("Put() error = %v", err)
				}
			}

			key := bpfVfioInterruptKey{Eventfd: eventfd}
			if !tt.disabled {
				count.Generation = tt.generation
			}
			if tt.eventfd {
				if err = objs.VfioInterrupts.Put(&key, &count); err != nil {
					t.Fatalf("Put() error = %v", err)
				}
			}

			l, err := link.AttachTracing(link.TracingOptions{Program: objs.Handler})
			if errors.Is(err, ebpf.ErrNotSupported) {
				t.Skipf("requires fentry: %v", err)
			}
			if err != nil {
				t.Fatalf("AttachTracing() error = %v", err)
			}
			defer l.Close()

			if _, err = objs.Handler.Run(nil); err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			var got bpfVfioInterruptCount
			if err = objs.VfioInterrupts.Lookup(&key, &got); tt.eventfd && err != nil {
				t.Fatalf("Lookup() error = %v", err)
			}
			if got.Count != tt.wantEventfd {
				t.Errorf("count of the eventfd = %d, want %d", got.Count, tt.wantEventfd)
			}

			got = bpfVfioInterruptCount{}
			if err = objs.VfioIrqs.Lookup(&number, &got); tt.irq && err != nil {
				t.Fatalf("Lookup() error = %v", err)
			}
			if got.Count != tt.wantIrq {
				t.Errorf("count of the interrupt number = %d, want %d", got.Count, tt.wantIrq)
			}
		})
	}
}

func TestMappings(t *testing.T) {
	tracer := newMapsTracer(t)

	underflow := int64(-4096)
	for iommu, mapped := range map[uint64]uint64{1: 1 << 20, 2: uint64(underflow)} {
		value := bpfVfioMapping{CgroupId: 100, Tgid: uint32(iommu), VendorId: 3, MappedBytes: mapped, Seeded: uint32(iommu) - 1}
		if err := tracer.objs.VfioMappings.Put(&iommu, &value); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
	}

	mappings, err := tracer.Mappings()
	if err != nil {
		t.Fatalf("Mappings() error = %v", err)
	}

	slices.SortFunc(mappings, func(a, b Mapping) int {
		return int(a.Process.TGID) - int(b.Process.TGID)
	})

	want := []Mapping{
		{Process: Process{CgroupID: 100, TGID: 1}, VendorID: 3, Bytes: 1 << 20},
		{Process: Process{CgroupID: 100, TGID: 2}, VendorID: 3, Seeded: true},
	}
	if !slices.Equal(mappings, want) {
		t.Errorf("Mappings() = %+v, want %+v", mappings, want)
	}
}

func TestInterruptsFinal(t *testing.T) {
	tracer := newMapsTracer(t)

	address, err := encodeAddress(testAddress)
	if err != nil {
		t.Fatalf("encodeAddress() error = %v", err)
	}
	if err = tracer.objs.VfioGenerations.Put(&address, uint64(2)); err != nil {
		t.Fatalf("Put() error = %v", err)
	}

	entries := []struct {
		name       string
		retiredNs  uint64
		generation uint64
		final      bool
	}{
		{"active", 0, 2, false},
		{"registered after the devices were read", 0, 3, false},
		{"disabled", 0, 1, true},
		{"retired", 7, 2, true},
	}

	for i, entry := range entries {
		key := bpfVfioInterruptKey{Eventfd: uint64(i) + 1, RetiredNs: entry.retiredNs}
		value := testInterrupts(t, 42, uint64(i), 5)
		value.Generation = entry.generation
		if err = tracer.objs.VfioInterrupts.Put(&key, &value); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
	}

	got := readInterrupts(t, tracer)
	if len(got) != len(entries) {
		t.Fatalf("Interrupts() returned %d entries, want %d", len(got), len(entries))
	}

	for i, entry := range entries {
		if got[i].Final != entry.final {
			t.Errorf("%s: Final = %v, want %v", entry.name, got[i].Final, entry.final)
		}
		if got[i].PciAddress != testAddress || got[i].Count != 5 || got[i].Process != (Process{CgroupID: 100, TGID: 42}) {
			t.Errorf("%s: Interrupts() = %+v", entry.name, got[i])
		}
	}
}

func TestDeleteInterrupts(t *testing.T) {
	key := bpfVfioInterruptKey{Eventfd: 0xffff888100000000}

	t.Run("unchanged entry is deleted", func(t *testing.T) {
		tracer := newMapsTracer(t)
		value := testInterrupts(t, 1, 10, 5)
		if err := tracer.objs.VfioInterrupts.Put(&key, &value); err != nil {
			t.Fatalf("Put() error = %v", err)
		}

		deleted, err := tracer.DeleteInterrupts(readInterrupts(t, tracer)[0])
		if err != nil || !deleted {
			t.Errorf("DeleteInterrupts() = %v, %v, want true, nil", deleted, err)
		}
		if got := readInterrupts(t, tracer); len(got) != 0 {
			t.Errorf("Interrupts() = %+v, want none", got)
		}
	})

	t.Run("entry of another process is kept", func(t *testing.T) {
		tracer := newMapsTracer(t)
		value := testInterrupts(t, 1, 10, 5)
		if err := tracer.objs.VfioInterrupts.Put(&key, &value); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
		old := readInterrupts(t, tracer)[0]

		value = testInterrupts(t, 2, 20, 1)
		if err := tracer.objs.VfioInterrupts.Put(&key, &value); err != nil {
			t.Fatalf("Put() error = %v", err)
		}

		deleted, err := tracer.DeleteInterrupts(old)
		if err != nil || deleted {
			t.Errorf("DeleteInterrupts() = %v, %v, want false, nil", deleted, err)
		}

		got := readInterrupts(t, tracer)
		if len(got) != 1 || got[0].Process.TGID != 2 || got[0].Count != 1 {
			t.Errorf("Interrupts() = %+v, want the entry of process 2", got)
		}
	})

	t.Run("missing entry is not an error", func(t *testing.T) {
		deleted, err := newMapsTracer(t).DeleteInterrupts(Interrupts{key: key})
		if err != nil || deleted {
			t.Errorf("DeleteInterrupts() = %v, %v, want false, nil", deleted, err)
		}
	})
}

func TestLoadAndAttach(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	tracer, err := New(false)
	if errors.Is(err, ebpf.ErrNotSupported) {
		t.Skipf("requires the VFIO functions in kernel BTF: %v", err)
	}
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := tracer.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	if err = tracer.AddDevice(testDevice(t), 3); err != nil {
		t.Fatalf("AddDevice() error = %v", err)
	}

	if err = tracer.Attach(); err != nil {
		t.Fatalf("Attach() error = %v", err)
	}

	if err = tracer.Attach(); err == nil {
		t.Error("second Attach() error = nil, want error")
	}

	if dropped, derr := tracer.DroppedEvents(); derr != nil || dropped != 0 {
		t.Errorf("DroppedEvents() = %d, %v, want 0, nil", dropped, derr)
	}

	if _, err = tracer.SkippedEvents(); err != nil {
		t.Errorf("SkippedEvents() error = %v", err)
	}
}
