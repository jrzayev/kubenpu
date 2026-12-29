package vfio

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

const testAddress = "0000:00:03.0"

var testGroup = openfiles.Device{Major: 240, Minor: 7}

func testDevice() discovery.Device {
	return discovery.Device{
		DriverName: "vfio-pci",
		PciAddress: testAddress,
		Nodes: []discovery.Node{
			{Major: testGroup.Major, Minor: testGroup.Minor, Path: "/dev/vfio/7"},
			{Major: 241, Minor: 0, Path: "/dev/vfio/devices/vfio0"},
		},
	}
}

func newMapsTracer(t *testing.T) *Tracer {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("requires root to create eBPF maps")
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}
	spec.Programs = nil

	tracer := &Tracer{groups: make(map[openfiles.Device]uint32)}
	if err = spec.LoadAndAssign(&tracer.objs.bpfMaps, nil); err != nil {
		t.Fatalf("LoadAndAssign() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := tracer.objs.bpfMaps.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	if err = tracer.AddDevice(testDevice(), 3); err != nil {
		t.Fatalf("AddDevice() error = %v", err)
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
		return int(a.ID.RegisteredNs) - int(b.ID.RegisteredNs)
	})

	return interrupts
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
		{"vfio_mapping", unsafe.Sizeof(bpfVfioMapping{}), 24},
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
	seeded := []uint64{1, 2, 3}

	if got := closedFiles(seeded, []openfiles.Holder{{File: 3}, {File: 1}, {File: 9}}); !slices.Equal(got, []uint64{2}) {
		t.Errorf("closedFiles() = %v, want [2]", got)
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

func TestMappings(t *testing.T) {
	tracer := newMapsTracer(t)

	underflow := int64(-4096)
	for iommu, mapped := range map[uint64]uint64{1: 1 << 20, 2: uint64(underflow)} {
		value := bpfVfioMapping{CgroupId: 100, Tgid: uint32(iommu), VendorId: 3, MappedBytes: mapped}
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
		{Process: Process{CgroupID: 100, TGID: 2}, VendorID: 3},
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

	if err = tracer.AddDevice(testDevice(), 3); err != nil {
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
