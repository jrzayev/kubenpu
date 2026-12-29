package tpu

import (
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

type Vendor struct{}

func init() {
	hw.RegisterVendor(&Vendor{})
}

func (v *Vendor) Name() string {
	return "tpu"
}

func (v *Vendor) Match(d discovery.Device) bool {
	return d.DriverName == "vfio-pci" && d.PciVendor() == discovery.PciVendorGoogle
}

func (v *Vendor) Ioctls() map[uint32]hw.Kind {
	return nil
}

func (v *Vendor) AllocSizeOffsets() map[uint32]uint16 {
	return nil
}

func (v *Vendor) Weight(cmd uint32, payload []byte) uint64 {
	return 0
}

func (v *Vendor) DeviceStats(d discovery.Device) (hw.Stats, error) {
	return hw.Stats{}, hw.ErrNotSupported
}

var _ hw.Vendor = (*Vendor)(nil)
