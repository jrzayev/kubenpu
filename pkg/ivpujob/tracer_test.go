package ivpujob

import (
	"testing"
	"unsafe"
)

func TestJobEventSize(t *testing.T) {
	if got := unsafe.Sizeof(bpfJobEvent{}); got != 24 {
		t.Errorf("sizeof(job_event) = %d, want 24", got)
	}
}

func TestSpecLoads(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}

	if spec.Programs[bpfProgKubenpuIvpuJob] == nil {
		t.Errorf("program %s is missing", bpfProgKubenpuIvpuJob)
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
