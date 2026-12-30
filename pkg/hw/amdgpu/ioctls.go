package amdgpu

import "github.com/jrzayev/kubenpu/pkg/hw"

const (
	drmAmdgpuGemCreate     uint32 = 0x40
	drmAmdgpuCs            uint32 = 0x44
	drmAmdgpuWaitCs        uint32 = 0x49
	drmAmdgpuWaitFences    uint32 = 0x52
	drmSyncobjWait         uint32 = 0xc3
	drmSyncobjTimelineWait uint32 = 0xca
)

func (v *Vendor) Ioctls() map[uint32]hw.Kind {
	return map[uint32]hw.Kind{
		drmAmdgpuCs:            hw.KindSubmit,
		drmAmdgpuGemCreate:     hw.KindAlloc,
		drmAmdgpuWaitCs:        hw.KindWait,
		drmAmdgpuWaitFences:    hw.KindWait,
		drmSyncobjWait:         hw.KindWait,
		drmSyncobjTimelineWait: hw.KindWait,
	}
}

func (v *Vendor) AllocSizeOffsets() map[uint32]uint16 {
	return map[uint32]uint16{
		drmAmdgpuGemCreate: 0,
	}
}
