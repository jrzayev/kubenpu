package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/kfd"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/modhook"
)

const (
	testAmdGPU      = "0000:01:00.0"
	testOtherAmdGPU = "0000:02:00.0"
	testKfdMajor    = 511
)

func writeKfdFiles(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()
	for name, data := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}

	return root
}

func TestReadKfdFiles(t *testing.T) {
	const properties = "simd_count 1216\nsimd_per_cu 4\nlocation_id 256\ndomain 0\ndrm_render_minor 128\n"

	tests := []struct {
		name   string
		files  map[string]string
		states []string
		status string
	}{
		{"driver not loaded", nil, []string{"unknown, no process", "unknown, no process", "not found"}, statusWarn},
		{
			"no process",
			map[string]string{"topology/nodes/0/gpu_id": "0", "topology/nodes/1/gpu_id": "11", "topology/nodes/1/properties": properties},
			[]string{"unknown, no process", "unknown, no process", "found, 1 GPU(s) with 304 compute units"}, statusOK,
		},
		{
			"all files",
			map[string]string{
				"proc/100/vram_11": "4096", "proc/100/stats_11/cu_occupancy": "0",
				"topology/nodes/1/gpu_id": "11", "topology/nodes/1/properties": properties,
			},
			[]string{"found", "found", "found, 1 GPU(s) with 304 compute units"}, statusOK,
		},
		{
			"GPU without busy compute units",
			map[string]string{"proc/100/vram_11": "4096", "proc/100/stats_11/evicted_ms": "0", "topology/nodes/1/gpu_id": "11"},
			[]string{"found", "not found", "not found"}, statusWarn,
		},
		{
			"files with an error",
			map[string]string{"proc/100/vram_11": "x", "proc/100/pasid": "0", "topology/nodes/1/gpu_id": "x"},
			[]string{"not readable, invalid value", "not found", "not readable, invalid GPU id"}, statusWarn,
		},
		{
			"one of two processes",
			map[string]string{"proc/100/vram_11": "x", "proc/200/vram_11": "1", "proc/200/stats_11/cu_occupancy": "x", "topology/nodes/0/gpu_id": "0"},
			[]string{"found", "not readable, invalid value", "found, 0 GPU(s) with 0 compute units"}, statusWarn,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := readKfdFiles(writeKfdFiles(t, tt.files), []string{testAmdGPU})
			if len(files) != len(tt.states) {
				t.Fatalf("readKfdFiles() = %v, want %d files", files, len(tt.states))
			}
			for i, state := range tt.states {
				if !strings.HasPrefix(files[i].State, state) {
					t.Errorf("%s = %q, want %q", files[i].Name, files[i].State, state)
				}
			}
			if got := checkKfdFiles(files); got.Status != tt.status || !strings.Contains(got.Detail, "cu_occupancy: "+tt.states[1]) {
				t.Errorf("checkKfdFiles() = %+v, want status %s", got, tt.status)
			}

			var out bytes.Buffer
			printKfdFiles(&out, files)
			if got := strings.Count(out.String(), "\n"); got != 4 {
				t.Errorf("printKfdFiles() = %q, want 4 lines", out.String())
			}
		})
	}
}

func TestKfdDevices(t *testing.T) {
	if got := kfdDevices(discovery.Paths{SysfsKfdPath: t.TempDir()}); len(got) != 0 {
		t.Errorf("without the device: kfdDevices() = %v, want none", got)
	}

	devices := kfdDevices(discovery.Paths{SysfsKfdPath: writeKfdFiles(t, map[string]string{"dev": "511:0\n"})})
	if len(devices) != 1 || formatNodes(devices[0].Nodes) != "511:0" || devices[0].PciAddress != discovery.Kfd {
		t.Fatalf("kfdDevices() = %v, want kfd with 511:0", devices)
	}
	if vendor := hw.GetVendor(devices[0]); vendor == nil || vendor.Name() != amdgpuVendor {
		t.Errorf("GetVendor(kfd) = %v, want %s", vendor, amdgpuVendor)
	}

	devices = append(devices, discovery.Device{DriverName: "amdgpu", PciAddress: testAmdGPU}, discovery.Device{DriverName: "i915", PciAddress: "x"})
	if got := amdgpuAddresses(devices); !slices.Equal(got, []string{testAmdGPU}) {
		t.Errorf("amdgpuAddresses() = %v, want %s", got, testAmdGPU)
	}
}

func TestHookLabel(t *testing.T) {
	failed := errors.New("failed")
	tests := []struct {
		name  string
		hooks []modhook.Status
		err   error
		want  string
	}{
		{"driver not loaded", nil, nil, "none"},
		{"no agent", []modhook.Status{{Expected: modhook.HookFentry}}, nil, "fentry (expected)"},
		{"in use", []modhook.Status{{Expected: modhook.HookFentry, InUse: modhook.HookKprobe}}, nil, "kprobe"},
		{"error", nil, failed, ""},
	}

	for _, tt := range tests {
		got, err := hookLabel("", func(string) ([]modhook.Status, error) { return tt.hooks, tt.err })
		if got != tt.want || !errors.Is(err, tt.err) {
			t.Errorf("%s: hookLabel() = %q, %v, want %q, %v", tt.name, got, err, tt.want, tt.err)
		}
	}
}

func usage(memory, busy map[uint32]kfd.Sample) kfd.Usage {
	return kfd.Usage{Memory: memory, Busy: busy}
}

func TestKfdTrace(t *testing.T) {
	calls := newTraceAggregator(func(uint32) string { return "python" })
	calls.addNode(testKfdMajor, 0, discovery.Kfd, amdgpuVendor)
	calls.addNode(driMajor, 128, testAmdGPU, amdgpuVendor)
	for _, event := range []loader.Event{
		{TGID: 1, Major: testKfdMajor, Cmd: 0xc0284b16, Kind: uint8(hw.KindAlloc)},
		{TGID: 1, Major: testKfdMajor, Cmd: 0xc0184b0c, Kind: uint8(hw.KindWait)},
		{TGID: 1, Major: testKfdMajor, Cmd: 0x80084b01},
		{TGID: 5, Major: testKfdMajor, Cmd: 0x80084b01},
		{TGID: 6, Major: driMajor, Minor: 128, Cmd: 0xc0206444, Kind: uint8(hw.KindSubmit)},
	} {
		calls.add(event)
	}

	path := writeKfdFiles(t, map[string]string{
		"topology/nodes/1/gpu_id":     "11",
		"topology/nodes/1/properties": "simd_count 608\nsimd_per_cu 4\nlocation_id 256\ndomain 0\ndrm_render_minor 128\n",
		"topology/nodes/2/gpu_id":     "12",
		"topology/nodes/2/properties": "simd_count 608\nsimd_per_cu 4\nlocation_id 257\ndomain 0\ndrm_render_minor 129\n",
		"topology/nodes/3/gpu_id":     "13",
		"topology/nodes/3/properties": "simd_count 1216\nsimd_per_cu 4\nlocation_id 512\ndomain 0\ndrm_render_minor 136\n",
	})
	gpus, err := kfd.ReadGPUs(path, []string{testAmdGPU, testOtherAmdGPU})
	if err != nil {
		t.Fatalf("ReadGPUs() error = %v", err)
	}

	trace := newKfdTrace(calls, nil)
	trace.update(map[uint32]kfd.Usage{
		1: usage(map[uint32]kfd.Sample{11: {Value: 100}, 12: {Value: 20}, 13: {}}, map[uint32]kfd.Sample{11: {Value: 7}, 12: {Value: 1}, 13: {}}),
		2: usage(map[uint32]kfd.Sample{13: {Value: 9}}, map[uint32]kfd.Sample{13: {Err: errors.New("failed")}}),
		3: usage(map[uint32]kfd.Sample{13: {}}, nil),
		4: usage(map[uint32]kfd.Sample{13: {}}, map[uint32]kfd.Sample{13: {Err: errors.New("failed")}}),
	}, gpus)
	trace.update(map[uint32]kfd.Usage{
		1: usage(map[uint32]kfd.Sample{11: {Value: 50}, 12: {}, 13: {}}, map[uint32]kfd.Sample{11: {}, 12: {}, 13: {Value: 2}}),
		4: usage(map[uint32]kfd.Sample{13: {}}, map[uint32]kfd.Sample{13: {Err: errors.New("failed")}}),
	}, gpus)

	var out bytes.Buffer
	printTrace(&out, calls, time.Second)
	out.WriteString("\n")
	printKfdUsage(&out, trace.rows())

	var got []string
	for line := range strings.Lines(out.String()) {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}
	want := []string{
		"PID COMM DEVICE VENDOR IOCTL KIND COUNT",
		"1 python kfd amdgpu 0x1 - 1",
		"1 python kfd amdgpu 0xc wait 1",
		"1 python kfd amdgpu 0x16 alloc 1",
		"5 python kfd amdgpu 0x1 - 1",
		"6 python 0000:01:00.0 amdgpu 0x44 submit 1",
		"",
		"DEVICE VENDOR SUBMIT ALLOC WAIT UNMAPPED",
		"0000:01:00.0 amdgpu 1 0 0 0",
		"kfd amdgpu - 1 1 2",
		"",
		"PID COMM VENDOR GPU GPU MEMORY BYTES BUSY COMPUTE UNITS",
		"1 python amdgpu 0000:01:00.0 120 8",
		"1 python amdgpu 0000:02:00.0 0 2",
		"2 python amdgpu 0000:02:00.0 9 unknown",
		"3 python amdgpu 0000:02:00.0 unknown unknown",
		"4 python amdgpu 0000:02:00.0 0 unknown",
		"5 python amdgpu - unknown unknown",
	}
	if !slices.Equal(got, want) {
		t.Errorf("trace =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
