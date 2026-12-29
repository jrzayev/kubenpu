package tpu

import (
	"errors"
	"testing"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

func TestMatch(t *testing.T) {
	v := &Vendor{}

	tests := []struct {
		driver string
		pciID  string
		want   bool
	}{
		{"vfio-pci", "1ae0:0063", true},
		{"vfio-pci", "1AE0:0063", true},
		{"vfio-pci", "8086:5917", false},
		{"mlx5_vfio_pci", "1ae0:0063", false},
		{"gve", "1ae0:0042", false},
		{"vfio-pci", "", false},
		{"", "1ae0:0063", false},
	}

	for _, tt := range tests {
		if got := v.Match(discovery.Device{DriverName: tt.driver, PciID: tt.pciID}); got != tt.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tt.driver, tt.pciID, got, tt.want)
		}
	}
}

func TestNoIoctls(t *testing.T) {
	v := &Vendor{}

	if got := v.Ioctls(); len(got) != 0 {
		t.Errorf("Ioctls() = %v, want none", got)
	}

	if got := v.AllocSizeOffsets(); len(got) != 0 {
		t.Errorf("AllocSizeOffsets() = %v, want none", got)
	}
}

func TestDeviceStats(t *testing.T) {
	if _, err := (&Vendor{}).DeviceStats(discovery.Device{}); !errors.Is(err, hw.ErrNotSupported) {
		t.Errorf("DeviceStats() error = %v, want %v", err, hw.ErrNotSupported)
	}
}

func TestRegistered(t *testing.T) {
	vendor := hw.GetVendor(discovery.Device{DriverName: "vfio-pci", PciID: "1ae0:0063"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want tpu")
	}

	if got := vendor.Name(); got != "tpu" {
		t.Errorf("Name() = %q, want %q", got, "tpu")
	}
}
