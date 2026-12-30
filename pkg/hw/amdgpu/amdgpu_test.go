package amdgpu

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
		{"amdgpu", true},
		{"i915", false},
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
		0x44: hw.KindSubmit,
		0x40: hw.KindAlloc,
		0x49: hw.KindWait,
		0x52: hw.KindWait,
		0xc3: hw.KindWait,
		0xca: hw.KindWait,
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
	vendor := hw.GetVendor(discovery.Device{DriverName: "amdgpu"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want amdgpu")
	}

	if got := vendor.Name(); got != "amdgpu" {
		t.Errorf("Name() = %q, want %q", got, "amdgpu")
	}

	if hw.GetVendorID("amdgpu") == 0 {
		t.Error("GetVendorID(amdgpu) = 0, want non-zero")
	}
}

func TestAllocSizeOffsets(t *testing.T) {
	want := map[uint32]uint16{
		0x40: 0,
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
			"vram used",
			map[string]string{"mem_info_vram_used": "1048576\n"},
			hw.Stats{MemoryUsedBytes: 1048576, HasMemoryUsed: true},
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
