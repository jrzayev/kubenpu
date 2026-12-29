package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/loader"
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

func TestIoctlLabel(t *testing.T) {
	tests := []struct {
		nr   uint32
		want string
	}{
		{0x44, "0x44"},
		{0x40, "0x40"},
		{0x9f, "0x9f"},
		{0xa0, "0xa0 (core)"},
		{0xca, "0xca (core)"},
		{0x09, "0x9 (core)"},
	}

	for _, tt := range tests {
		if got := ioctlLabel(tt.nr); got != tt.want {
			t.Errorf("ioctlLabel(%#x) = %q, want %q", tt.nr, got, tt.want)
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

func TestRegisterTraceDevicesSkipsNvidia(t *testing.T) {
	devices := []discovery.Device{{DriverName: "nvidia", PciAddress: "0000:65:00.0", Nodes: []discovery.Node{{Major: 195}}}}
	a := newTraceAggregator(procComm)

	registered, err := registerTraceDevices(nil, a, devices, false)
	if err != nil || registered != 0 || len(a.nodes) != 0 {
		t.Errorf("registerTraceDevices() = %d, %v with %d nodes, want 0, nil without nodes", registered, err, len(a.nodes))
	}
}

func TestRegisterTraceDevicesSkipsVfio(t *testing.T) {
	devices := []discovery.Device{
		{DriverName: "vfio-pci", PciID: "1ae0:0063", PciAddress: "0000:00:04.0", Nodes: []discovery.Node{{Major: 240}}},
		{DriverName: "vfio-pci", PciID: "8086:5917", PciAddress: "0000:00:05.0", Nodes: []discovery.Node{{Major: 240, Minor: 1}}},
	}

	for _, all := range []bool{false, true} {
		a := newTraceAggregator(procComm)

		registered, err := registerTraceDevices(nil, a, devices, all)
		if err != nil || registered != 0 || len(a.nodes) != 0 {
			t.Errorf("registerTraceDevices(all=%v) = %d, %v with %d nodes, want 0, nil without nodes",
				all, registered, err, len(a.nodes))
		}
	}
}
