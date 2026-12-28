package jobtrace

import (
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

func TestJobEventSize(t *testing.T) {
	if got := unsafe.Sizeof(ivpuJobEvent{}); got != 32 {
		t.Errorf("sizeof(job_event) = %d, want 32", got)
	}
}

func TestSpecLoads(t *testing.T) {
	tests := []struct {
		name     string
		load     func() (*ebpf.CollectionSpec, error)
		programs []string
	}{
		{"ivpu", loadIvpu, []string{ivpuProgKubenpuIvpuJob}},
		{"i915", loadI915, []string{i915ProgKubenpuI915RequestAdd, i915ProgKubenpuI915FenceSignaled}},
		{"ivpuFence", loadIvpuFence, []string{ivpuFenceProgKubenpuIvpuFenceInit, ivpuFenceProgKubenpuIvpuFenceSignaled}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := tt.load()
			if err != nil {
				t.Fatalf("load() error = %v", err)
			}

			for _, name := range tt.programs {
				if spec.Programs[name] == nil {
					t.Errorf("program %s is missing", name)
				}
			}
		})
	}
}

func TestCloseWithoutLoad(t *testing.T) {
	tracer := &Tracer{}

	if err := tracer.Close(); err != nil {
		t.Errorf("Close() error = %v, want nil", err)
	}

	if err := tracer.Close(); err != nil {
		t.Errorf("second Close() error = %v, want nil", err)
	}
}
