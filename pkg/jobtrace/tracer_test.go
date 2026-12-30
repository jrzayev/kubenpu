package jobtrace

import (
	"errors"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const (
	swSyncPath        = "/sys/kernel/debug/sync/sw_sync"
	swSyncCreateFence = 0xC0285700
	swSyncIncrease    = 0x40045701
)

type swSyncFence struct {
	value uint32
	name  [32]byte
	fd    int32
}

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
		{"ivpuFence", loadIvpuFence, []string{
			ivpuFenceProgKubenpuIvpuFenceInit, ivpuFenceProgKubenpuIvpuFenceSignaled, ivpuFenceProgKubenpuIvpuFenceDestroy,
		}},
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
			if got := spec.Maps[ivpuMapJobs].Type; got != ebpf.Hash {
				t.Errorf("type of the job map = %s, want %s, lost jobs are not counted", got, ebpf.Hash)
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

func swSyncIoctl(t *testing.T, timeline *os.File, request uintptr, argument unsafe.Pointer) {
	t.Helper()

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, timeline.Fd(), request, uintptr(argument)); errno != 0 {
		t.Fatalf("sw_sync ioctl %#x error = %v", request, errno)
	}
}

func TestIvpuFenceJobs(t *testing.T) {
	const minor = 7
	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}
	timeline, err := os.OpenFile(swSyncPath, os.O_RDWR, 0)
	if err != nil {
		t.Skipf("requires sw_sync fences: %v", err)
	}
	defer timeline.Close()

	spec, err := loadIvpuFence()
	if err != nil {
		t.Fatalf("loadIvpuFence() error = %v", err)
	}
	spec.Maps[ivpuFenceMapJobs].MaxEntries = 2
	if err = errors.Join(
		spec.Variables[ivpuFenceVarNpuMinor].Set(uint32(minor)),
		spec.Variables[ivpuFenceVarNpuDriver].Set([]byte("sw_sync\x00\x00\x00")),
	); err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	tracer, err := traceFences(spec, false)
	if err != nil {
		t.Fatalf("traceFences() error = %v", err)
	}
	defer tracer.Close()

	check := func(step string, running int, lost uint64) {
		t.Helper()

		var key uint64
		var value []byte
		entries := 0
		jobs := tracer.objs.(*ivpuFenceObjects).Jobs.Iterate()
		for jobs.Next(&key, &value) {
			entries++
		}

		dropped, derr := tracer.DroppedEvents()
		if entries != running || dropped != lost || errors.Join(jobs.Err(), derr) != nil {
			t.Errorf("%s: %d running, %d lost, error %v, want %d running, %d lost", step, entries, dropped,
				errors.Join(jobs.Err(), derr), running, lost)
		}
	}
	start := func(value uint32) int {
		fence := &swSyncFence{value: value}
		swSyncIoctl(t, timeline, swSyncCreateFence, unsafe.Pointer(fence))
		return int(fence.fd)
	}

	first, second := start(1), start(2)
	check("two jobs", 2, 0)
	third := start(3)
	check("no place for the third job", 2, 1)

	_ = unix.Close(second)
	check("job destroyed before it finished", 1, 1)

	swSyncIoctl(t, timeline, swSyncIncrease, unsafe.Pointer(new(uint32(1))))
	check("job finished", 0, 1)
	tracer.rb.SetDeadline(time.Now().Add(time.Second))
	event, err := tracer.ReadEvent()
	if err != nil || event.TGID != uint32(os.Getpid()) || event.Minor != minor || event.DurationNs == 0 {
		t.Errorf("ReadEvent() = %+v, %v, want the job of process %d on minor %d", event, err, os.Getpid(), minor)
	}

	_, _ = unix.Close(first), unix.Close(third)
	tracer.rb.SetDeadline(time.Now().Add(10 * time.Millisecond))
	if event, err = tracer.ReadEvent(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("ReadEvent() = %+v, %v, want no more jobs", event, err)
	}
}
