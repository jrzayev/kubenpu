package main

import (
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
