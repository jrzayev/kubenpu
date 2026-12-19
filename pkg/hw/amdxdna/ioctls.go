package amdxdna

import "github.com/jrzayev/kubenpu/pkg/hw"

const (
	drmAmdxdnaCreateBo     uint32 = 0x43
	drmAmdxdnaExecCmd      uint32 = 0x46
	drmAmdxdnaWaitCmd      uint32 = 0x49
	drmSyncobjTimelineWait uint32 = 0xca
)

func (v *Vendor) Ioctls() map[uint32]hw.Kind {
	return map[uint32]hw.Kind{
		drmAmdxdnaExecCmd:      hw.KindSubmit,
		drmAmdxdnaCreateBo:     hw.KindAlloc,
		drmAmdxdnaWaitCmd:      hw.KindWait,
		drmSyncobjTimelineWait: hw.KindWait,
	}
}

func (v *Vendor) AllocSizeOffsets() map[uint32]uint16 {
	return map[uint32]uint16{
		drmAmdxdnaCreateBo: 16,
	}
}
