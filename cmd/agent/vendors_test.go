package main

import (
	"testing"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

func TestVendorsRegistered(t *testing.T) {
	tests := map[string]string{
		"i915":       "i915",
		"intel_vpu":  "ivpu",
		"qaic":       "qaic",
		"habanalabs": "habanalabs",
		"xe":         "xe",
		"amdxdna":    "amdxdna",
		"amdgpu":     "amdgpu",
	}

	ids := make(map[uint32]string, len(tests))

	for driver, name := range tests {
		vendor := hw.GetVendor(discovery.Device{DriverName: driver})
		if vendor == nil {
			t.Errorf("GetVendor(%q) = nil, want %s", driver, name)
			continue
		}

		if got := vendor.Name(); got != name {
			t.Errorf("GetVendor(%q).Name() = %q, want %q", driver, got, name)
		}

		id := hw.GetVendorID(name)
		if id == 0 {
			t.Errorf("GetVendorID(%q) = 0, want non-zero", name)
		}

		if other, ok := ids[id]; ok {
			t.Errorf("GetVendorID(%q) = %d, same as %q", name, id, other)
		}
		ids[id] = name
	}
}

func TestVfioVendorsRegistered(t *testing.T) {
	tests := map[string]string{
		"1ae0:0063": "tpu",
		"8086:5917": "vfio",
	}

	for pciID, name := range tests {
		vendor := hw.GetVendor(discovery.Device{DriverName: "vfio-pci", PciID: pciID})
		if vendor == nil {
			t.Errorf("GetVendor(%q) = nil, want %s", pciID, name)
			continue
		}

		if got := vendor.Name(); got != name {
			t.Errorf("GetVendor(%q).Name() = %q, want %q", pciID, got, name)
		}

		if hw.GetVendorID(name) == 0 {
			t.Errorf("GetVendorID(%q) = 0, want non-zero", name)
		}
	}
}

func TestNvidiaVendorRegistered(t *testing.T) {
	for _, driver := range []string{"nvidia", "nvidia_rs"} {
		vendor := hw.GetVendor(discovery.Device{DriverName: driver})
		if vendor == nil || vendor.Name() != nvidiaVendor {
			t.Errorf("GetVendor(%q) = %v, want %s", driver, vendor, nvidiaVendor)
		}
	}
}

func TestVendorIoctlsValid(t *testing.T) {
	for _, driver := range []string{"i915", "intel_vpu", "qaic", "habanalabs", "xe", "amdxdna", "amdgpu"} {
		vendor := hw.GetVendor(discovery.Device{DriverName: driver})
		if vendor == nil {
			continue
		}

		ioctls := vendor.Ioctls()
		if len(ioctls) == 0 {
			t.Errorf("%s: Ioctls() is empty", vendor.Name())
		}

		for nr, kind := range ioctls {
			if nr > 0xff {
				t.Errorf("%s: ioctl nr %#x does not fit in cmd & 0xff", vendor.Name(), nr)
			}

			if kind == hw.KindUnknown {
				t.Errorf("%s: ioctl nr %#x has kind unknown", vendor.Name(), nr)
			}
		}

		for nr := range vendor.AllocSizeOffsets() {
			if ioctls[nr] != hw.KindAlloc {
				t.Errorf("%s: ioctl nr %#x has an alloc size offset but is not alloc", vendor.Name(), nr)
			}
		}
	}
}
