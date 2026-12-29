package nvidia

import "github.com/jrzayev/kubenpu/pkg/modhook"

const tracerName = "nvidia"

const (
	handlerRM = iota
	handlerUVM
)

const (
	programsRM    = "kubenpu_nvidia_rm"
	programsUVM   = "kubenpu_nvidia_uvm"
	programsClose = "kubenpu_nvidia_close"
)

var modules = []modhook.Module{
	{
		Name: "nvidia",
		Handlers: []modhook.Handler{{
			Index: handlerRM, Ioctl: "nvidia_unlocked_ioctl", Program: programsRM,
			Release: "nvidia_close", ReleaseProgram: programsClose,
		}},
	},
	{
		Name:     "nvidia_uvm",
		Handlers: []modhook.Handler{{Index: handlerUVM, Ioctl: "uvm_unlocked_ioctl_entry", Program: programsUVM}},
	},
	{
		Name: "nvidia_rs",
		Handlers: []modhook.Handler{
			{
				Index: handlerRM, Ioctl: "nv_rs_rmapi_ioctl_entry", Program: programsRM,
				Release: "nv_rs_rmapi_release_entry", ReleaseProgram: programsClose,
			},
			{Index: handlerUVM, Ioctl: "nv_rs_uvm_ioctl_entry", Program: programsUVM},
		},
	},
}

func DriverLoaded(modulePath string) bool {
	return modhook.Loaded(modulePath, modules)
}

func ReadStatus(modulePath string) ([]modhook.Status, error) {
	return modhook.ReadStatus(modulePath, tracerName, modules)
}

func tracksRelease(handlers []modhook.Handler) bool {
	for _, h := range handlers {
		if h.Index == handlerRM && h.Release != "" {
			return true
		}
	}

	return false
}
