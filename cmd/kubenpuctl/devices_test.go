package main

import (
	"slices"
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

func TestPrintDevices(t *testing.T) {
	devices := []discovery.Device{
		{DriverName: "i915", PciID: "8086:5917", PciAddress: "0000:00:02.0", NumaNode: "0", Nodes: []discovery.Node{{Major: 226}}},
		{DriverName: "nvidia", PciAddress: "0000:65:00.0", NumaNode: "1", Nodes: []discovery.Node{{Major: 195}, {Major: 226, Minor: 1}}},
	}

	tests := []struct {
		name string
		hook string
		want [][]string
	}{
		{"without NVIDIA", "", [][]string{
			{"DRIVER", "PCI", "ID", "ADDRESS", "NODES", "VENDOR", "NUMA"},
			{"i915", "8086:5917", "0000:00:02.0", "226:0", "i915", "0"},
		}},
		{"with NVIDIA", "fentry", [][]string{
			{"DRIVER", "PCI", "ID", "ADDRESS", "NODES", "VENDOR", "NUMA", "HOOK"},
			{"i915", "8086:5917", "0000:00:02.0", "226:0", "i915", "0", "-"},
			{"nvidia", "-", "0000:65:00.0", "195:0,226:1", "nvidia", "1", "fentry"},
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			printDevices(&out, devices[:len(tt.want)-1], tt.hook)

			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) != len(tt.want) {
				t.Fatalf("printDevices() = %q, want %d lines", out.String(), len(tt.want))
			}
			for i, line := range lines {
				if got := strings.Fields(line); !slices.Equal(got, tt.want[i]) {
					t.Errorf("line %d = %q, want %q", i, got, tt.want[i])
				}
			}
		})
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
