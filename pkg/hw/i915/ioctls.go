//
// Created by Javid Rzayev on 10.08.26.
//

package i915

import "github.com/jrzayev/kubenpu/pkg/hw"

const (
	drmI915GemCreate       uint32 = 0x5b
	drmI915GemExecbuffer2  uint32 = 0x69
	drmI915GemWait         uint32 = 0x6c
	drmI915GemCreateExt    uint32 = 0x7c
	drmSyncobjWait         uint32 = 0xc3
	drmSyncobjTimelineWait uint32 = 0xca
)

func (v *Vendor) Ioctls() map[uint32]hw.Kind {
	return map[uint32]hw.Kind{
		drmI915GemExecbuffer2:  hw.KindSubmit,
		drmI915GemCreate:       hw.KindAlloc,
		drmI915GemCreateExt:    hw.KindAlloc,
		drmI915GemWait:         hw.KindWait,
		drmSyncobjWait:         hw.KindWait,
		drmSyncobjTimelineWait: hw.KindWait,
	}
}

func (v *Vendor) AllocSizeOffsets() map[uint32]uint16 {
	return map[uint32]uint16{
		drmI915GemCreate:    0,
		drmI915GemCreateExt: 0,
	}
}
