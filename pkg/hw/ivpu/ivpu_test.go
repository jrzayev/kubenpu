package ivpu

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
		{"intel_vpu", true},
		{"ivpu", false},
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
		0x4d: hw.KindSubmit,
		0x45: hw.KindSubmit,
		0x42: hw.KindAlloc,
		0x46: hw.KindWait,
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
	vendor := hw.GetVendor(discovery.Device{DriverName: "intel_vpu"})
	if vendor == nil {
		t.Fatal("GetVendor() = nil, want ivpu")
	}

	if got := vendor.Name(); got != "ivpu" {
		t.Errorf("Name() = %q, want %q", got, "ivpu")
	}

	if hw.GetVendorID("ivpu") == 0 {
		t.Error("GetVendorID(ivpu) = 0, want non-zero")
	}
}
