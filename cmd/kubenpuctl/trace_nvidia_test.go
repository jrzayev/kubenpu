package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/nvidia"
)

const (
	testGPU      = "0000:65:00.0"
	testUvmMajor = 510
)

func newTestNvidiaTrace() *nvidiaTrace {
	calls := newTraceAggregator(func(uint32) string { return "python" })
	calls.addNode(discovery.NvidiaMajor, 0, testGPU, nvidiaVendor)
	calls.addNode(discovery.NvidiaMajor, 255, discovery.NvidiaControl, nvidiaVendor)
	calls.addNode(testUvmMajor, 0, discovery.NvidiaUvm, nvidiaVendor)
	calls.addNode(driMajor, 128, testGPU, nvidiaVendor)

	return &nvidiaTrace{calls: calls, memory: make(processMemory[uint32])}
}

func TestTraceNvidiaCalls(t *testing.T) {
	calls := newTestNvidiaTrace().calls

	events := []loader.Event{
		{TGID: 1, Major: discovery.NvidiaMajor, Minor: 255, Cmd: 0xc030462b, Kind: uint8(hw.KindAlloc)},
		{TGID: 1, Major: discovery.NvidiaMajor, Minor: 255, Cmd: 0xc030462b, Kind: uint8(hw.KindUnknown)},
		{TGID: 1, Major: discovery.NvidiaMajor, Minor: 0, Cmd: 0xc020462a},
		{TGID: 1, Major: driMajor, Minor: 128, Cmd: 0xc010642a},
		{TGID: 1, Major: testUvmMajor, Minor: 0, Cmd: 0x30000001},
		{TGID: 1, Major: testUvmMajor, Minor: 0, Cmd: 0x1},
	}
	for _, event := range events {
		calls.add(event)
	}

	var buf bytes.Buffer
	printTrace(&buf, calls, time.Second)

	var got []string
	for line := range strings.Lines(buf.String()) {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}

	want := []string{
		"PID COMM DEVICE VENDOR IOCTL KIND COUNT",
		"1 python 0000:65:00.0 nvidia 0x2a - 1",
		"1 python 0000:65:00.0 nvidia 0x2a (core) - 1",
		"1 python nvidia-uvm nvidia 0x1 - 1",
		"1 python nvidia-uvm nvidia 0x30000001 - 1",
		"1 python nvidiactl nvidia 0x2b - 1",
		"1 python nvidiactl nvidia 0x2b alloc 1",
		"",
		"DEVICE VENDOR SUBMIT ALLOC WAIT UNMAPPED",
		"0000:65:00.0 nvidia - 0 - 2",
		"nvidia-uvm nvidia - 0 - 2",
		"nvidiactl nvidia - 1 - 1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("printTrace() =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestGPUMemoryRows(t *testing.T) {
	nt := newTestNvidiaTrace()

	first := nvidia.AllocationID{Client: 1, Object: 1, CreatedNs: 1}
	second := nvidia.AllocationID{Client: 1, Object: 2, CreatedNs: 2}
	known, idle := nvidia.Process{CgroupID: 1, TGID: 1}, nvidia.Process{CgroupID: 1, TGID: 2}
	old, ended := nvidia.Process{CgroupID: 1, TGID: 3}, nvidia.Process{CgroupID: 1, TGID: 4}

	nt.readMemory(nvidia.Memory{
		Processes: map[nvidia.Process]nvidia.Unknown{ended: nvidia.Known},
	})
	nt.readMemory(nvidia.Memory{
		Processes: map[nvidia.Process]nvidia.Unknown{
			known: nvidia.Known,
			idle:  nvidia.Known,
			old:   nvidia.UnknownOpenedBefore,
		},
		Allocations: []nvidia.Allocation{
			{ID: first, Process: known, Bytes: 100},
			{ID: first, Process: known, Bytes: 100},
			{ID: second, Process: known, Bytes: 50},
			{ID: first, Process: old, Bytes: 100},
		},
	})
	nt.calls.add(loader.Event{TGID: 5, Major: discovery.NvidiaMajor, Minor: 255, Cmd: 0xc020462a})
	nt.calls.add(loader.Event{TGID: 6, Major: driMajor, Minor: 128, Cmd: 0xc010642a})

	want := map[uint32]string{1: "150", 2: "0", 3: "unknown", 4: "unknown", 5: "unknown"}
	rows := nt.rows()
	if len(rows) != len(want) {
		t.Errorf("rows() returned %d rows, want %d", len(rows), len(want))
	}
	for i, row := range rows {
		if got := row.Memory.String(); got != want[row.PID] {
			t.Errorf("GPU memory of process %d = %s, want %s", row.PID, got, want[row.PID])
		}
		if i > 0 && rows[i-1].PID >= row.PID {
			t.Errorf("rows() not sorted by process: %d before %d", rows[i-1].PID, row.PID)
		}
	}

	var buf bytes.Buffer
	printGPUMemory(&buf, rows)
	for _, want := range []string{"GPU MEMORY BYTES", "150", "unknown"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("printGPUMemory() output does not contain %q:\n%s", want, buf.String())
		}
	}
}
