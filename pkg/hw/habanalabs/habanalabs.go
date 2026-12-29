package habanalabs

import (
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

type Vendor struct{}

func init() {
	hw.RegisterVendor(&Vendor{})
}

func (v *Vendor) Name() string {
	return "habanalabs"
}

func (v *Vendor) Match(d discovery.Device) bool {
	return d.DriverName == "habanalabs"
}

func (v *Vendor) DeviceStats(d discovery.Device) (hw.Stats, error) {
	return hw.Stats{}, hw.ErrNotSupported
}

var _ hw.Vendor = (*Vendor)(nil)
