package vfio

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
		{"vfio-pci", "8086:5917", true},
		{"mlx5_vfio_pci", "15b3:101e", true},
		{"vfio-pci", "1ae0:0063", false},
		{"vfio-pci", "1AE0:0063", false},
		{"i915", "8086:5917", false},
		{"", "8086:5917", false},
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
	vendor := hw.GetVendor(discovery.Device{DriverName: "vfio-pci", PciID: "8086:5917"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want vfio")
	}

	if got := vendor.Name(); got != "vfio" {
		t.Errorf("Name() = %q, want %q", got, "vfio")
	}
}
