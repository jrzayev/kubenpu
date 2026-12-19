package qaic

import "github.com/jrzayev/kubenpu/pkg/hw"

const (
	drmQaicCreateBo         uint32 = 0x41
	drmQaicExecuteBo        uint32 = 0x44
	drmQaicPartialExecuteBo uint32 = 0x45
	drmQaicWaitBo           uint32 = 0x46
)

func (v *Vendor) Ioctls() map[uint32]hw.Kind {
	return map[uint32]hw.Kind{
		drmQaicExecuteBo:        hw.KindSubmit,
		drmQaicPartialExecuteBo: hw.KindSubmit,
		drmQaicCreateBo:         hw.KindAlloc,
		drmQaicWaitBo:           hw.KindWait,
	}
}

func (v *Vendor) AllocSizeOffsets() map[uint32]uint16 {
	return map[uint32]uint16{
		drmQaicCreateBo: 0,
	}
}
