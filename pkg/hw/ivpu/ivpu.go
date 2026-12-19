//
// Created by Javid Rzayev on 10.08.26.
//

package ivpu

import (
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

type Vendor struct{}

func init() {
	hw.RegisterVendor(&Vendor{})
}

func (v *Vendor) Name() string {
	return "ivpu"
}

func (v *Vendor) Match(d discovery.Device) bool {
	return d.DriverName == "intel_vpu"
}

func (v *Vendor) Weight(cmd uint32, payload []byte) uint64 {
	return 0
}

func (v *Vendor) DeviceStats(d discovery.Device) (hw.Stats, error) {
	busyUs, hasBusy, err := hw.ReadUintAttr(d.SysfsPath, "npu_busy_time_us")
	if err != nil {
		return hw.Stats{}, err
	}

	memoryUsed, hasMemoryUsed, err := hw.ReadUintAttr(d.SysfsPath, "npu_memory_utilization")
	if err != nil {
		return hw.Stats{}, err
	}

	if !hasBusy && !hasMemoryUsed {
		return hw.Stats{}, hw.ErrNotSupported
	}

	return hw.Stats{
		BusyNs:          busyUs * 1000,
		MemoryUsedBytes: memoryUsed,
		HasBusy:         hasBusy,
		HasMemoryUsed:   hasMemoryUsed,
	}, nil
}

var _ hw.Vendor = (*Vendor)(nil)
