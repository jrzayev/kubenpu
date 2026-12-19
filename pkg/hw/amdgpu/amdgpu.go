package amdgpu

import (
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

type Vendor struct{}

func init() {
	hw.RegisterVendor(&Vendor{})
}

func (v *Vendor) Name() string {
	return "amdgpu"
}

func (v *Vendor) Match(d discovery.Device) bool {
	return d.DriverName == "amdgpu"
}

func (v *Vendor) Weight(cmd uint32, payload []byte) uint64 {
	return 0
}

func (v *Vendor) DeviceStats(d discovery.Device) (hw.Stats, error) {
	memoryUsed, ok, err := hw.ReadUintAttr(d.SysfsPath, "mem_info_vram_used")
	if err != nil {
		return hw.Stats{}, err
	}

	if !ok {
		return hw.Stats{}, hw.ErrNotSupported
	}

	return hw.Stats{MemoryUsedBytes: memoryUsed, HasMemoryUsed: true}, nil
}

var _ hw.Vendor = (*Vendor)(nil)
