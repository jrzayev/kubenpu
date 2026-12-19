package habanalabs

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
		{"habanalabs", true},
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
		0x42: hw.KindSubmit,
		0x43: hw.KindWait,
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
	vendor := hw.GetVendor(discovery.Device{DriverName: "habanalabs"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want habanalabs")
	}

	if got := vendor.Name(); got != "habanalabs" {
		t.Errorf("Name() = %q, want %q", got, "habanalabs")
	}

	if hw.GetVendorID("habanalabs") == 0 {
		t.Error("GetVendorID(habanalabs) = 0, want non-zero")
	}
}

func TestAllocSizeOffsets(t *testing.T) {
	want := map[uint32]uint16{}

	got := (&Vendor{}).AllocSizeOffsets()
	if !maps.Equal(got, want) {
		t.Errorf("AllocSizeOffsets() = %v, want %v", got, want)
	}
}
