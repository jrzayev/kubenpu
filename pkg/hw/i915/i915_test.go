package i915

import (
	"maps"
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
		{"i915", true},
		{"xe", false},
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
		0x69: hw.KindSubmit,
		0x5b: hw.KindAlloc,
		0x7c: hw.KindAlloc,
		0x6c: hw.KindWait,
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
	vendor := hw.GetVendor(discovery.Device{DriverName: "i915"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want i915")
	}

	if got := vendor.Name(); got != "i915" {
		t.Errorf("Name() = %q, want %q", got, "i915")
	}

	if hw.GetVendorID("i915") == 0 {
		t.Error("GetVendorID(i915) = 0, want non-zero")
	}
}

func TestAllocSizeOffsets(t *testing.T) {
	want := map[uint32]uint16{
		0x5b: 0,
		0x7c: 0,
	}

	got := (&Vendor{}).AllocSizeOffsets()
	if !maps.Equal(got, want) {
		t.Errorf("AllocSizeOffsets() = %v, want %v", got, want)
	}
}
