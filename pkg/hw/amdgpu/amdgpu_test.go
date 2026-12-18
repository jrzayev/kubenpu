package amdgpu

import (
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
