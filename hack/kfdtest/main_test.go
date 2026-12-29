package main

import (
	"testing"
	"time"
	"unsafe"
)

func TestValidate(t *testing.T) {
	valid := config{modules: "modules", agent: "agent", partitions: 1, memoryMiB: 4, busy: 50, hold: time.Second}

	tests := []struct {
		name    string
		change  func(*config)
		wantErr bool
	}{
		{"valid", func(*config) {}, false},
		{"loaded driver", func(c *config) { c.modules, c.agent = "", "" }, false},
		{"most partitions", func(c *config) { c.partitions = maxPartitions }, false},
		{"most memory", func(c *config) { c.memoryMiB = maxMemoryMiB }, false},
		{"idle", func(c *config) { c.busy = 0 }, false},
		{"all units busy", func(c *config) { c.busy = maxPercent }, false},
		{"no partition", func(c *config) { c.partitions = 0 }, true},
		{"too many partitions", func(c *config) { c.partitions = maxPartitions + 1 }, true},
		{"no memory", func(c *config) { c.memoryMiB = 0 }, true},
		{"too much memory", func(c *config) { c.memoryMiB = maxMemoryMiB + 1 }, true},
		{"too busy", func(c *config) { c.busy = maxPercent + 1 }, true},
		{"negative hold", func(c *config) { c.hold = -time.Second }, true},
		{"agent without modules", func(c *config) { c.modules = "" }, true},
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

func TestRequests(t *testing.T) {
	const both = iocRead | iocWrite

	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"get version", request(iocRead, 'K', iocGetVersion, uint32(unsafe.Sizeof(versionCall{}))), 0x80084B01},
		{"create queue", request(both, 'K', iocCreateQueue, uint32(unsafe.Sizeof(queueCall{}))), 0xC0584B02},
		{"destroy queue", request(both, 'K', iocDestroyQueue, uint32(unsafe.Sizeof(destroyQueueCall{}))), 0xC0084B03},
		{"wait events", request(both, 'K', iocWaitEvents, uint32(unsafe.Sizeof(waitCall{}))), 0xC0184B0C},
		{"alloc memory", request(both, 'K', iocAllocMemory, uint32(unsafe.Sizeof(allocCall{}))), 0xC0284B16},
		{"free memory", request(iocWrite, 'K', iocFreeMemory, uint32(unsafe.Sizeof(freeCall{}))), 0x40084B17},
		{"create process", request(0, 'K', iocCreateProcess, 0), 0x4B27},
		{"submit", request(both, 'd', iocSubmitDRM, uint32(unsafe.Sizeof(submitCall{}))), 0xC0186444},
	}

	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}

func TestParseGPU(t *testing.T) {
	const properties = "cpu_cores_count 0\nsimd_count 608\nsimd_per_cu 4\nlocation_id 26\ndomain 1\ndrm_render_minor 129\n"

	got, err := parseGPU("50002\n", properties)
	if err != nil {
		t.Fatalf("parseGPU() error = %v", err)
	}
	if want := (gpu{id: 50002, address: "0001:00:03.0", units: 152, renderer: 129}); got != want {
		t.Errorf("parseGPU() = %+v, want %+v", got, want)
	}

	for name, text := range map[string]string{
		"no units": "simd_count 608\nlocation_id 24\n",
		"invalid":  "simd_count many\nsimd_per_cu 4\n",
	} {
		if _, err = parseGPU("50002", text); err == nil {
			t.Errorf("parseGPU() with %s error = nil, want error", name)
		}
	}
}

func TestReadSample(t *testing.T) {
	const metrics = `# TYPE kubenpu_gpu_memory_allocated_bytes gauge
kubenpu_gpu_memory_allocated_bytes{container="a",device="0000:00:03.0",vendor="amdgpu"} 1.048576e+06
kubenpu_gpu_memory_allocated_bytes{container="b",device="0000:00:04.0",vendor="amdgpu"} 2.097152e+06
kubenpu_gpu_memory_allocated_bytes{container="b",device="",vendor="nvidia"} 7
kubenpu_gpu_compute_units_busy{container="a",device="0000:00:03.0",vendor="amdgpu"} 152
kubenpu_alloc_bytes_total{container="a",device="kfd",vendor="amdgpu"} 4.194304e+06
kubenpu_alloc_bytes_total{container="a",device="0000:00:03.0",vendor="amdgpu"} 7
kubenpu_ioctl_total{container="a",device="kfd",kind="alloc",vendor="amdgpu"} 2
kubenpu_ioctl_total{container="a",device="kfd",kind="wait",vendor="amdgpu"} 5
kubenpu_ioctl_total{container="a",device="kfd",kind="unknown",vendor="amdgpu"} 9
`
	gpus := []gpu{{id: 1, address: "0000:00:03.0"}, {id: 2, address: "0000:00:03.0"}, {id: 3, address: "0000:00:04.0"}}

	got, err := readSample(metrics, gpus)
	if err != nil {
		t.Fatalf("readSample() error = %v", err)
	}
	want := sample{memory: "3145728", busy: "152", bytes: "4194304", allocs: "2", waits: "5", errors: noSeries}
	if got != want {
		t.Errorf("readSample() = %v, want %v", got, want)
	}

	if _, err = readSample(metrics, gpus[:2]); err == nil {
		t.Error("readSample() with memory of an unknown device error = nil, want error")
	}
	if _, err = readSample(`kubenpu_gpu_compute_units_busy{vendor="amdgpu"} x`, gpus); err == nil {
		t.Error("readSample() with an invalid value error = nil, want error")
	}
}

func TestAddresses(t *testing.T) {
	got := addresses([]gpu{{address: "a", units: 152}, {address: "a", units: 152}, {address: "b", units: 304}})

	if len(got) != 2 || got["a"] != 304 || got["b"] != 304 {
		t.Errorf("addresses() = %v, want 304 units for a and b", got)
	}
}
