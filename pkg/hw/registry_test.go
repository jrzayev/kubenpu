package hw

import (
	"testing"

	"github.com/jrzayev/kubenpu/pkg/discovery"
)

type fakeVendor struct {
	name   string
	driver string
}

func (f *fakeVendor) Name() string {
	return f.name
}

func (f *fakeVendor) Match(d discovery.Device) bool {
	return d.DriverName == f.driver
}

func (f *fakeVendor) Ioctls() map[uint32]Kind {
	return nil
}

func (f *fakeVendor) AllocSizeOffsets() map[uint32]uint16 {
	return nil
}

func (f *fakeVendor) Weight(cmd uint32, payload []byte) uint64 {
	return 0
}

func (f *fakeVendor) DeviceStats(d discovery.Device) (Stats, error) {
	return Stats{}, ErrNotSupported
}

func withVendors(t *testing.T, vendors ...Vendor) {
	t.Helper()

	saved := registeredVendors
	registeredVendors = nil
	t.Cleanup(func() {
		registeredVendors = saved
	})

	for _, v := range vendors {
		RegisterVendor(v)
	}
}

func TestGetVendor(t *testing.T) {
	first := &fakeVendor{name: "first", driver: "drv_a"}
	second := &fakeVendor{name: "second", driver: "drv_b"}
	withVendors(t, first, second)

	if got := GetVendor(discovery.Device{DriverName: "drv_a"}); got != first {
		t.Errorf("GetVendor(drv_a) = %v, want first", got)
	}

	if got := GetVendor(discovery.Device{DriverName: "drv_b"}); got != second {
		t.Errorf("GetVendor(drv_b) = %v, want second", got)
	}

	if got := GetVendor(discovery.Device{DriverName: "unknown"}); got != nil {
		t.Errorf("GetVendor(unknown) = %v, want nil", got)
	}
}

func TestGetVendorFirstMatchWins(t *testing.T) {
	first := &fakeVendor{name: "first", driver: "same"}
	second := &fakeVendor{name: "second", driver: "same"}
	withVendors(t, first, second)

	if got := GetVendor(discovery.Device{DriverName: "same"}); got != first {
		t.Errorf("GetVendor(same) = %v, want first", got)
	}
}

func TestGetVendorID(t *testing.T) {
	withVendors(t,
		&fakeVendor{name: "first", driver: "drv_a"},
		&fakeVendor{name: "second", driver: "drv_b"},
	)

	tests := []struct {
		name string
		want uint32
	}{
		{"first", 1},
		{"second", 2},
		{"unknown", 0},
		{"", 0},
	}

	for _, tt := range tests {
		if got := GetVendorID(tt.name); got != tt.want {
			t.Errorf("GetVendorID(%q) = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestGetVendorEmptyRegistry(t *testing.T) {
	withVendors(t)

	if got := GetVendor(discovery.Device{DriverName: "i915"}); got != nil {
		t.Errorf("GetVendor() = %v, want nil", got)
	}

	if got := GetVendorID("i915"); got != 0 {
		t.Errorf("GetVendorID() = %d, want 0", got)
	}
}
