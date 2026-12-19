package xe

import "github.com/jrzayev/kubenpu/pkg/hw"

const (
	drmXeGemCreate     uint32 = 0x41
	drmXeExec          uint32 = 0x49
	drmXeWaitUserFence uint32 = 0x4a
)

func (v *Vendor) Ioctls() map[uint32]hw.Kind {
	return map[uint32]hw.Kind{
		drmXeExec:          hw.KindSubmit,
		drmXeGemCreate:     hw.KindAlloc,
		drmXeWaitUserFence: hw.KindWait,
	}
}

func (v *Vendor) AllocSizeOffsets() map[uint32]uint16 {
	return map[uint32]uint16{
		drmXeGemCreate: 8,
	}
}
