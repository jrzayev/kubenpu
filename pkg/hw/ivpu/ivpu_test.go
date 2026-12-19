package ivpu

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

func TestMatch(t *testing.T) {
	v := &Vendor{}

	tests := []struct {
		driver string
		want   bool
	}{
		{"intel_vpu", true},
		{"ivpu", false},
		{"qaic", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := v.Match(discovery.Device{DriverName: tt.driver}); got != tt.want {
			t.Errorf("Match(%q) = %v, want %v", tt.driver, got, tt.want)
		}
	}
}

func TestIoctls(t *testing.T) {
	want := map[uint32]hw.Kind{
		0x4d: hw.KindSubmit,
		0x45: hw.KindSubmit,
		0x42: hw.KindAlloc,
		0x46: hw.KindWait,
	}

	got := (&Vendor{}).Ioctls()
	if len(got) != len(want) {
		t.Fatalf("Ioctls() has %d entries, want %d", len(got), len(want))
	}

	for nr, kind := range want {
		if got[nr] != kind {
			t.Errorf("Ioctls()[%#x] = %v, want %v", nr, got[nr], kind)
		}
	}
}

func TestRegistered(t *testing.T) {
	vendor := hw.GetVendor(discovery.Device{DriverName: "intel_vpu"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want ivpu")
	}

	if got := vendor.Name(); got != "ivpu" {
		t.Errorf("Name() = %q, want %q", got, "ivpu")
	}

	if hw.GetVendorID("ivpu") == 0 {
		t.Error("GetVendorID(ivpu) = 0, want non-zero")
	}
}

func TestAllocSizeOffsets(t *testing.T) {
	want := map[uint32]uint16{
		0x42: 0,
	}

	got := (&Vendor{}).AllocSizeOffsets()
	if !maps.Equal(got, want) {
		t.Errorf("AllocSizeOffsets() = %v, want %v", got, want)
	}
}

func TestDeviceStats(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		want    hw.Stats
		wantErr error
	}{
		{"no attributes", nil, hw.Stats{}, hw.ErrNotSupported},
		{
			"busy only",
			map[string]string{"npu_busy_time_us": "1500\n"},
			hw.Stats{BusyNs: 1500000, HasBusy: true},
			nil,
		},
		{
			"busy and memory",
			map[string]string{"npu_busy_time_us": "0\n", "npu_memory_utilization": "4096\n"},
			hw.Stats{MemoryUsedBytes: 4096, HasBusy: true, HasMemoryUsed: true},
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatalf("WriteFile() error = %v", err)
				}
			}

			got, err := (&Vendor{}).DeviceStats(discovery.Device{SysfsPath: dir})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("DeviceStats() error = %v, want %v", err, tt.wantErr)
			}

			if got != tt.want {
				t.Errorf("DeviceStats() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
