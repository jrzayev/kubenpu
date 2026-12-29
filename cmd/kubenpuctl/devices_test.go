package main

import (
	"strings"
	"testing"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

func TestDevicesCommandRegistered(t *testing.T) {
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == "devices" {
			return
		}
	}

	t.Fatal("devices command is not registered on root")
}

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

	for driver, name := range tests {
		vendor := hw.GetVendor(discovery.Device{DriverName: driver})
		if vendor == nil {
			t.Errorf("GetVendor(%q) = nil, want %s", driver, name)
			continue
		}

		if got := vendor.Name(); got != name {
			t.Errorf("GetVendor(%q).Name() = %q, want %q", driver, got, name)
		}
	}
}

func TestVfioVendorsRegistered(t *testing.T) {
	for pciID, name := range map[string]string{"1ae0:0063": "tpu", "8086:5917": "vfio"} {
		vendor := hw.GetVendor(discovery.Device{DriverName: "vfio-pci", PciID: pciID})
		if vendor == nil || vendor.Name() != name {
			t.Errorf("GetVendor(%q) = %v, want %s", pciID, vendor, name)
		}
	}
}

func TestDiscoverDevicesInvalidPciIDs(t *testing.T) {
	t.Setenv("KUBENPU_VFIO_PCI_IDS", "8086:5917,intel")

	if _, err := discoverDevices(); err == nil || !strings.Contains(err.Error(), "KUBENPU_VFIO_PCI_IDS") {
		t.Errorf("discoverDevices() error = %v, want an error that names KUBENPU_VFIO_PCI_IDS", err)
	}
}

func TestFormatNodes(t *testing.T) {
	if got := formatNodes(nil); got != "-" {
		t.Errorf("formatNodes(nil) = %q, want %q", got, "-")
	}

	nodes := []discovery.Node{{Major: 240, Minor: 1}, {Major: 241, Minor: 7}}
	if got, want := formatNodes(nodes), "240:1,241:7"; got != want {
		t.Errorf("formatNodes() = %q, want %q", got, want)
	}
}
