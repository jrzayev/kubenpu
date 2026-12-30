package main

import (
	"testing"
	"time"
	"unsafe"
)

func TestValidate(t *testing.T) {
	valid := config{driver: driverNvidia, modules: "modules", agent: "agent", memoryMiB: 4, hold: time.Second, rounds: 1}

	tests := []struct {
		name    string
		change  func(*config)
		wantErr bool
	}{
		{"valid", func(*config) {}, false},
		{"other driver", func(c *config) { c.driver = driverNvidiaRs }, false},
		{"loaded driver", func(c *config) { c.modules, c.agent = "", "" }, false},
		{"most memory", func(c *config) { c.memoryMiB = maxMemoryMiB }, false},
		{"unknown driver", func(c *config) { c.driver = "nouveau" }, true},
		{"path as driver", func(c *config) { c.driver = "../nvidia" }, true},
		{"no memory", func(c *config) { c.memoryMiB = 0 }, true},
		{"too much memory", func(c *config) { c.memoryMiB = maxMemoryMiB + 1 }, true},
		{"negative hold", func(c *config) { c.hold = -time.Second }, true},
		{"agent without modules", func(c *config) { c.modules = "" }, true},
		{"cost", func(c *config) { c.agent, c.cost = "", "none,kprobe,fentry" }, false},
		{"cost with agent", func(c *config) { c.cost = methodNone }, true},
		{"cost without rounds", func(c *config) { c.agent, c.cost, c.rounds = "", methodNone, 0 }, true},
		{"cost with unknown hook", func(c *config) { c.agent, c.cost = "", "none,uprobe" }, true},
		{"tracepoint of nvidia", func(c *config) { c.agent, c.cost = "", methodTracepoint }, true},
		{"tracepoint of nvidia_rs", func(c *config) {
			c.agent, c.driver, c.cost = "", driverNvidiaRs, methodTracepoint
		}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid
			tt.change(&cfg)

			if err := cfg.validate(); (err != nil) != tt.wantErr {
				t.Errorf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestArgumentSizes(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"alloc", unsafe.Sizeof(allocCall{}), 32},
		{"alloc with rights", unsafe.Sizeof(allocAccessCall{}), 48},
		{"alloc status", unsafe.Offsetof(allocCall{}.status), 28},
		{"alloc with rights status", unsafe.Offsetof(allocAccessCall{}.status), 40},
		{"free", unsafe.Sizeof(freeCall{}), 16},
		{"dup", unsafe.Sizeof(dupCall{}), 28},
		{"heap", unsafe.Sizeof(heapCall{}), 184},
		{"heap object", unsafe.Offsetof(heapCall{}.object), 44},
		{"heap size", unsafe.Offsetof(heapCall{}.size), 88},
		{"memory size", unsafe.Offsetof(allocParams{}.size), 64},
		{"xfer", unsafe.Sizeof(xferCall{}), 16},
	}

	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}

func TestRequest(t *testing.T) {
	if got, want := request(escAlloc, 48), uintptr(0xC030462B); got != want {
		t.Errorf("request() = %#x, want %#x", got, want)
	}
}

func TestCostSummary(t *testing.T) {
	empty := &costMethod{}
	if empty.median() != 0 || empty.mean() != 0 {
		t.Errorf("without calls median = %s and mean = %s, want 0", empty.median(), empty.mean())
	}

	m := &costMethod{times: []time.Duration{9, 1, 2}}
	if m.median() != 2 || m.mean() != 4 {
		t.Errorf("median = %d and mean = %d, want 2 and 4", m.median(), m.mean())
	}
}

func TestReadSample(t *testing.T) {
	const metrics = `# TYPE kubenpu_gpu_memory_allocated_bytes gauge
kubenpu_gpu_memory_allocated_bytes{container="a",vendor="nvidia"} 1.048576e+06
kubenpu_gpu_memory_allocated_bytes{container="b",vendor="nvidia"} 0
kubenpu_alloc_bytes_total{container="a",device="nvidiactl",vendor="nvidia"} 2.097152e+06
kubenpu_alloc_bytes_total{container="a",device="0000:00:02.0",vendor="i915"} 7
kubenpu_ioctl_total{container="a",device="nvidiactl",kind="alloc",vendor="nvidia"} 2
kubenpu_ioctl_total{container="a",device="nvidiactl",kind="unknown",vendor="nvidia"} 9
go_goroutines 7
`

	got, err := readSample(metrics)
	if err != nil {
		t.Fatalf("readSample() error = %v", err)
	}
	if want := (sample{memory: "1048576", bytes: "2097152", allocs: "2", errors: noSeries}); got != want {
		t.Errorf("readSample() = %v, want %v", got, want)
	}

	if _, err = readSample(`kubenpu_gpu_memory_allocated_bytes{vendor="nvidia"} x`); err == nil {
		t.Error("readSample() with an invalid value error = nil, want error")
	}
}
