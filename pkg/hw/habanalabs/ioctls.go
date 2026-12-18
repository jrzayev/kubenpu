package habanalabs

import "github.com/jrzayev/kubenpu/pkg/hw"

const (
	drmHlCs     uint32 = 0x42
	drmHlWaitCs uint32 = 0x43
)

func (v *Vendor) Ioctls() map[uint32]hw.Kind {
	return map[uint32]hw.Kind{
		drmHlCs:     hw.KindSubmit,
		drmHlWaitCs: hw.KindWait,
	}
}
