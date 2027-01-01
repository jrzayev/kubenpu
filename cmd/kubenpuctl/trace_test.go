package main

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"golang.org/x/sys/unix"
)

func newTestAggregator(calls map[uint32]int) *traceAggregator {
	a := newTraceAggregator(func(tgid uint32) string {
		calls[tgid]++
		return "proc" + string(rune('0'+tgid%10))
	})

	a.addNode(261, 0, "0000:3b:00.0", "qaic")
	a.addNode(226, 128, "0000:00:02.0", "-")

	return a
}

func TestTraceAggregator(t *testing.T) {
	calls := make(map[uint32]int)
	a := newTestAggregator(calls)

	for i := 0; i < 3; i++ {
		a.add(loader.Event{TGID: 1, Major: 261, Minor: 0, Cmd: 0xc0186444, Kind: uint8(hw.KindSubmit)})
	}
	a.add(loader.Event{TGID: 1, Major: 261, Minor: 0, Cmd: 0x40106446, Kind: uint8(hw.KindWait)})
	a.add(loader.Event{TGID: 1, Major: 261, Minor: 0, Cmd: 0xc0206441, Kind: uint8(hw.KindAlloc)})
	a.add(loader.Event{TGID: 1, Major: 261, Minor: 0, Cmd: 0x40086448, Kind: uint8(hw.KindUnknown)})
	a.add(loader.Event{TGID: 2, Major: 226, Minor: 128, Cmd: 0xc01064ca, Kind: uint8(hw.KindUnknown)})
	a.add(loader.Event{TGID: 3, Major: 999, Minor: 9, Cmd: 0x44, Kind: uint8(hw.KindSubmit)})

	if a.unknownNode != 1 {
		t.Errorf("unknownNode = %d, want 1", a.unknownNode)
	}

	if calls[1] != 1 || calls[2] != 1 {
		t.Errorf("comm lookups = %v, want one per tgid", calls)
	}

	if _, ok := calls[3]; ok {
		t.Error("comm looked up for an event on an unknown node")
	}

	rows := a.rows()
	if len(rows) != 5 {
		t.Fatalf("rows() returned %d rows, want 5", len(rows))
	}

	first := rows[0]
	if first.PID != 1 || first.Nr != 0x44 || first.Kind != hw.KindSubmit || first.Count != 3 {
		t.Errorf("rows()[0] = %+v, want pid 1, nr 0x44, submit, count 3", first)
	}

	for i := 1; i < len(rows); i++ {
		if rows[i-1].Count < rows[i].Count {
			t.Errorf("rows() not sorted by count: %d before %d", rows[i-1].Count, rows[i].Count)
		}
	}

	summary := a.summary()
	if len(summary) != 2 {
		t.Fatalf("summary() returned %d devices, want 2", len(summary))
	}

	want := map[string]deviceSummary{
		"0000:00:02.0": {Device: "0000:00:02.0", Vendor: "-", Unmapped: 1},
		"0000:3b:00.0": {Device: "0000:3b:00.0", Vendor: "qaic", Submit: 3, Alloc: 1, Wait: 1, Unmapped: 1},
	}

	for _, s := range summary {
		if s != want[s.Device] {
			t.Errorf("summary for %s = %+v, want %+v", s.Device, s, want[s.Device])
		}
	}

	if summary[0].Device > summary[1].Device {
		t.Error("summary() not sorted by device")
	}
}

func TestTraceEndedProgram(t *testing.T) {
	const (
		running = 1
		ended   = 2
		unseen  = 3
	)

	a := newTraceAggregator(func(tgid uint32) string {
		if tgid == running {
			return "python3"
		}
		return unknownComm
	})
	a.callerOf = func(cgroupID uint64, tgid uint32) (string, string, bool) {
		return map[uint32]string{running: "sh", ended: "curl"}[tgid], "llm.service", cgroupID == 7 && tgid != unseen
	}
	a.addNode(261, 0, "0000:3b:00.0", "qaic")

	want := map[uint32]string{running: "python3", ended: "curl", unseen: unknownComm}
	for tgid := range want {
		a.add(loader.Event{TGID: tgid, CgroupID: 7, Major: 261})
	}

	for _, row := range a.rows() {
		if row.Comm != want[row.PID] {
			t.Errorf("name of process %d = %q, want %q", row.PID, row.Comm, want[row.PID])
		}
	}
}

func TestIoctlLabel(t *testing.T) {
	tests := []struct {
		nr   uint32
		drm  bool
		want string
	}{
		{0x44, true, "0x44"},
		{0x40, true, "0x40"},
		{0x9f, true, "0x9f"},
		{0xa0, true, "0xa0 (core)"},
		{0xca, true, "0xca (core)"},
		{0x09, true, "0x9 (core)"},
		{0x2b, false, "0x2b"},
		{0xd3, false, "0xd3"},
		{0x30000001, false, "0x30000001"},
	}

	for _, tt := range tests {
		if got := ioctlLabel(tt.nr, tt.drm); got != tt.want {
			t.Errorf("ioctlLabel(%#x, %v) = %q, want %q", tt.nr, tt.drm, got, tt.want)
		}
	}
}

func TestKindLabel(t *testing.T) {
	tests := map[hw.Kind]string{
		hw.KindSubmit:  "submit",
		hw.KindAlloc:   "alloc",
		hw.KindWait:    "wait",
		hw.KindUnknown: "-",
	}

	for kind, want := range tests {
		if got := kindLabel(kind); got != want {
			t.Errorf("kindLabel(%d) = %q, want %q", kind, got, want)
		}
	}
}

func TestValidateTraceDuration(t *testing.T) {
	tests := []struct {
		d       time.Duration
		wantErr bool
	}{
		{0, true},
		{-time.Second, true},
		{500 * time.Millisecond, true},
		{time.Second, false},
		{10 * time.Second, false},
		{time.Hour, false},
		{time.Hour + time.Second, true},
	}

	for _, tt := range tests {
		if err := validateTraceDuration(tt.d); (err != nil) != tt.wantErr {
			t.Errorf("validateTraceDuration(%s) error = %v, wantErr %v", tt.d, err, tt.wantErr)
		}
	}
}

func TestPrintTrace(t *testing.T) {
	t.Run("no events", func(t *testing.T) {
		var buf bytes.Buffer
		printTrace(&buf, newTraceAggregator(procComm), 10*time.Second)

		if !strings.Contains(buf.String(), "no ioctls captured in 10s") {
			t.Errorf("printTrace() = %q, want no ioctls message", buf.String())
		}
	})

	t.Run("events", func(t *testing.T) {
		a := newTestAggregator(make(map[uint32]int))
		a.add(loader.Event{TGID: 1, Major: 261, Minor: 0, Cmd: 0xc0186444, Kind: uint8(hw.KindSubmit)})

		var buf bytes.Buffer
		printTrace(&buf, a, time.Second)

		for _, want := range []string{"PID", "COMM", "0000:3b:00.0", "qaic", "0x44", "submit", "SUBMIT", "UNMAPPED"} {
			if !strings.Contains(buf.String(), want) {
				t.Errorf("printTrace() output does not contain %q:\n%s", want, buf.String())
			}
		}
	})
}

func TestProcCommMissing(t *testing.T) {
	if got := procComm(0); got != "?" {
		t.Errorf("procComm(0) = %q, want %q", got, "?")
	}
}

func TestTraceCommandFlags(t *testing.T) {
	var found bool
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() != "trace" {
			continue
		}
		found = true

		tests := map[string]string{
			"duration": "10s",
			"all":      "false",
			"debug":    "false",
		}

		for name, def := range tests {
			f := cmd.Flags().Lookup(name)
			if f == nil {
				t.Errorf("trace flag --%s is missing", name)
				continue
			}

			if f.DefValue != def {
				t.Errorf("trace flag --%s default = %q, want %q", name, f.DefValue, def)
			}
		}
	}

	if !found {
		t.Fatal("trace command is not registered on root")
	}
}

func TestDrmTraceDevices(t *testing.T) {
	nvidiaNodes := []discovery.Node{{Major: discovery.NvidiaMajor}}
	devices := []discovery.Device{
		{DriverName: "i915", PciAddress: "0000:00:02.0", Nodes: []discovery.Node{{Major: driMajor, Minor: 128}}},
		{DriverName: "ast", PciAddress: "0000:00:03.0", Nodes: []discovery.Node{{Major: driMajor}}},
		{DriverName: "vfio-pci", PciID: "1ae0:0063", PciAddress: "0000:00:04.0", Nodes: []discovery.Node{{Major: 240}}},
		{DriverName: "nvidia", PciAddress: "0000:65:00.0", Nodes: nvidiaNodes},
		{DriverName: "nvidia", PciAddress: "0000:66:00.0", Nodes: append(nvidiaNodes, discovery.Node{Major: driMajor, Minor: 129})},
	}

	tests := map[bool][]string{
		false: {"0000:00:02.0"},
		true:  {"0000:00:02.0", "0000:00:03.0", "0000:66:00.0"},
	}

	for all, want := range tests {
		var got []string
		for _, d := range drmTraceDevices(devices, all) {
			got = append(got, d.PciAddress)
		}
		if !slices.Equal(got, want) {
			t.Errorf("drmTraceDevices(all=%v) = %v, want %v", all, got, want)
		}
	}
}

func TestTraceWithoutDevices(t *testing.T) {
	tests := map[bool]string{
		false: "no supported devices found, use --all to trace devices without a vendor",
		true:  "no DRM, accel, NVIDIA, AMD compute or VFIO devices found",
	}

	for all, want := range tests {
		var warnings bytes.Buffer

		s := &traceSession{calls: newTraceAggregator(procComm)}
		if _, err := s.start(&warnings, nil, all, false); err == nil || err.Error() != want {
			t.Errorf("start(all=%v) error = %v, want %s", all, err, want)
		}
		if warnings.Len() > 0 {
			t.Errorf("start(all=%v) printed %q, want nothing", all, warnings.String())
		}
	}
}

func TestAddPrivileges(t *testing.T) {
	denied := fmt.Errorf("map create: %w", unix.EPERM)
	unsupported := fmt.Errorf("fentry drm_ioctl: %w", ebpf.ErrNotSupported)

	tests := []struct {
		name    string
		err     error
		modules []string
		want    string
	}{
		{"not root", denied, nil, ": trace needs root, or CAP_BPF and CAP_PERFMON"},
		{"not root with a module", denied, []string{"drm"},
			": trace needs root, or CAP_BPF and CAP_PERFMON, and CAP_SYS_ADMIN for kernel module(s) drm"},
		{"module", unsupported, []string{"drm"}, ": trace needs CAP_SYS_ADMIN for kernel module(s) drm"},
		{"modules", unsupported, []string{"vfio", "vfio_pci_core"},
			": trace needs CAP_SYS_ADMIN for kernel module(s) vfio, vfio_pci_core"},
		{"built in", unsupported, nil, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := addPrivileges(tt.err, tt.modules)
			if want := tt.err.Error() + tt.want; got.Error() != want || !errors.Is(got, tt.err) {
				t.Errorf("addPrivileges() = %q, want %q", got, want)
			}
		})
	}
}

func TestNeedsSysAdminOtherError(t *testing.T) {
	if err := errors.New("no hooks attached"); needsSysAdmin(err) {
		t.Errorf("needsSysAdmin(%v) = true, want false", err)
	}
}

func TestMemorySize(t *testing.T) {
	tests := []struct {
		name string
		size memorySize
		want string
	}{
		{"never read", memorySize{}, "unknown"},
		{"unknown", memorySize{held: true}, "unknown"},
		{"nothing allocated", memorySize{known: true, held: true}, "0"},
		{"allocated", memorySize{bytes: 4096, known: true, held: true}, "4096"},
		{"ended", memorySize{bytes: 4096, known: true}, "4096"},
		{"ended before a size was read", memorySize{known: true}, "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.size.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProcessMemoryUpdate(t *testing.T) {
	memory := make(processMemory[uint32])

	steps := []struct {
		current map[uint32]memorySize
		want    string
	}{
		{map[uint32]memorySize{7: {bytes: 100, known: true}}, "100"},
		{map[uint32]memorySize{7: {bytes: 300, known: true}}, "300"},
		{map[uint32]memorySize{7: {bytes: 200, known: true}}, "300"},
		{map[uint32]memorySize{7: {}}, "unknown"},
		{map[uint32]memorySize{7: {bytes: 50, known: true}}, "50"},
		{nil, "50"},
	}

	for i, step := range steps {
		memory.update(step.current)
		if got := memory[7].String(); got != step.want {
			t.Errorf("step %d: memory = %s, want %s", i, got, step.want)
		}
	}

	if memory[7].held {
		t.Error("process holds memory after it ended")
	}
}

func TestPrintLost(t *testing.T) {
	counter := func(count uint64) func() (uint64, error) {
		return func() (uint64, error) { return count, nil }
	}

	var buf bytes.Buffer
	printLost(&buf, "event(s) lost", counter(0), counter(0))
	if buf.Len() > 0 {
		t.Errorf("printLost() = %q, want nothing", buf.String())
	}

	printLost(&buf, "event(s) lost", counter(2), counter(3))
	if want := "\n5 event(s) lost\n"; buf.String() != want {
		t.Errorf("printLost() = %q, want %q", buf.String(), want)
	}
}

type fakeTracer struct {
	limit  int
	minors []uint32
}

func (f *fakeTracer) AddDevice(_, minor, _ uint32) error {
	if len(f.minors) == f.limit {
		return fmt.Errorf("%w, the limit is %d", loader.ErrDeviceLimit, f.limit)
	}

	f.minors = append(f.minors, minor)
	return nil
}

func (f *fakeTracer) AddVendorIoctls(uint32, hw.Vendor) error {
	return nil
}

func TestRegisterTraceDevicesOverLimit(t *testing.T) {
	devices := []discovery.Device{
		{DriverName: "amdgpu", PciAddress: "0000:65:00.0", Nodes: []discovery.Node{{Major: 226, Minor: 1}, {Major: 226, Minor: 128}}},
		{DriverName: "amdgpu", PciAddress: "0000:66:00.0", Nodes: []discovery.Node{{Major: 226, Minor: 2}, {Major: 226, Minor: 129}}},
	}
	tracer := &fakeTracer{limit: 3}
	a := newTraceAggregator(func(uint32) string { return "" })

	if err := registerTraceDevices(tracer, a, devices); err != nil {
		t.Fatalf("registerTraceDevices() error = %v", err)
	}
	if want := []uint32{1, 128, 2}; !slices.Equal(tracer.minors, want) || len(a.nodes) != len(want) {
		t.Errorf("traced %v, named %d nodes, want %v", tracer.minors, len(a.nodes), want)
	}
}
