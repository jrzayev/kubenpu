package xe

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
		{"xe", true},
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
		0x49: hw.KindSubmit,
		0x41: hw.KindAlloc,
		0x4a: hw.KindWait,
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
	vendor := hw.GetVendor(discovery.Device{DriverName: "xe"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want xe")
	}

	if got := vendor.Name(); got != "xe" {
		t.Errorf("Name() = %q, want %q", got, "xe")
	}

	if hw.GetVendorID("xe") == 0 {
		t.Error("GetVendorID(xe) = 0, want non-zero")
	}
}

func TestAllocSizeOffsets(t *testing.T) {
	want := map[uint32]uint16{
		0x41: 8,
	}

	got := (&Vendor{}).AllocSizeOffsets()
	if !maps.Equal(got, want) {
		t.Errorf("AllocSizeOffsets() = %v, want %v", got, want)
	}
}
