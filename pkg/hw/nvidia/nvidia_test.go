package nvidia

import (
	"errors"
	"testing"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

func TestMatch(t *testing.T) {
	for driver, want := range map[string]bool{
		"nvidia": true, "nvidia_rs": true, "nouveau": false, "vfio-pci": false, "": false,
	} {
		if got := (&Vendor{}).Match(discovery.Device{DriverName: driver, PciID: "10DE:27B8"}); got != want {
			t.Errorf("Match(%q) = %v, want %v", driver, got, want)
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
	vendor := hw.GetVendor(discovery.Device{DriverName: "nvidia"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want nvidia")
	}

	if got := vendor.Name(); got != "nvidia" {
		t.Errorf("Name() = %q, want %q", got, "nvidia")
	}

	if hw.GetVendorID("nvidia") == 0 {
		t.Error("GetVendorID() = 0, want non-zero")
	}
}
