package kfd

import (
	"errors"
	"os"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/jrzayev/kubenpu/pkg/modhook"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"golang.org/x/sys/unix"
)

func newTestTracer(t *testing.T, path string, snapshot func() ([]openfiles.Holder, error)) *Tracer {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	tracer, err := New(Options{Path: path, ModulePath: t.TempDir(), Changed: func() {}, Snapshot: snapshot})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := tracer.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	return tracer
}

func readTracer(t *testing.T, tracer *Tracer) map[uint32]Process {
	t.Helper()

	processes, err := tracer.Processes()
	if err != nil {
		t.Fatalf("Processes() error = %v", err)
	}

	byID := make(map[uint32]Process, len(processes))
	for _, process := range processes {
		byID[process.TGID] = process
	}

	return byID
}

func TestDriverLoaded(t *testing.T) {
	path := t.TempDir()
	if DriverLoaded(path) {
		t.Error("DriverLoaded() = true without the device, want false")
	}

	writeFiles(t, path, map[string]string{"dev": "511:0\n"})
	if !DriverLoaded(path) {
		t.Error("DriverLoaded() = false, want true")
	}
}

func TestBPFTypeSizes(t *testing.T) {
	if got, want := unsafe.Sizeof(bpfModuleSettings{}), unsafe.Sizeof(modhook.Settings{}); got != want {
		t.Errorf("sizeof(module_settings) = %d, want %d", got, want)
	}
	if got := unsafe.Sizeof(bpfKfdProcess{}); got != 16 {
		t.Errorf("sizeof(kfd_process) = %d, want 16", got)
	}
}

func TestPrograms(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}

	used := map[string]bool{"kubenpu_kfd_process_exit": true}
	for _, m := range modules {
		for _, h := range m.Handlers {
			for _, hookType := range []modhook.HookType{modhook.HookFentry, modhook.HookKprobe} {
				for _, hook := range h.Hooks(hookType) {
					program, ok := spec.Programs[hook.Program]
					if !ok {
						t.Fatalf("%s: program %s not found", m.Name, hook.Program)
					}
					if isTracing := program.Type == ebpf.Tracing; isTracing != (hookType == modhook.HookFentry) {
						t.Errorf("%s: program %s has type %s", hookType, hook.Program, program.Type)
					}
					used[hook.Program] = true
				}
			}
		}
	}

	if len(used) != len(spec.Programs) {
		t.Errorf("used programs = %v, want all of %d", used, len(spec.Programs))
	}
}

func TestProcesses(t *testing.T) {
	path := t.TempDir()
	tracer := newTestTracer(t, path, nil)

	addProcess(t, path, 100, map[string]string{"vram_51234": "4096"})
	addProcess(t, path, 200, map[string]string{"vram_51234": "5"})
	for tgid, process := range map[uint32]bpfKfdProcess{
		100: {StartNs: 1, CgroupId: 7},
		200: {StartNs: ^uint64(0), CgroupId: 8},
	} {
		if err := tracer.objs.KfdProcesses.Put(&tgid, &process); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
	}

	got := readTracer(t, tracer)
	assertOwner(t, "started before the directory", got[100], 7, true)
	assertSamples(t, "memory", got[100].Usage.Memory, map[uint32]uint64{testGPU: 4096})
	assertOwner(t, "started after the directory", got[200], 0, false)
}

func TestOlderProcesses(t *testing.T) {
	path := t.TempDir()
	var failed error
	tracer := newTestTracer(t, path, func() ([]openfiles.Holder, error) {
		replaceProcess(t, path, 200, nil)
		addProcess(t, path, 300, nil)
		return []openfiles.Holder{
			{TGID: 100, CgroupID: 7}, {TGID: 200, CgroupID: 8}, {TGID: 300, CgroupID: 9}, {TGID: 400, CgroupID: 10},
		}, failed
	})
	addProcess(t, path, 100, nil)
	addProcess(t, path, 200, nil)

	failed = errors.New("host PID namespace required")
	if err := tracer.addOlderProcesses(); err != nil {
		t.Errorf("without hostPID: addOlderProcesses() error = %v, want nil", err)
	}
	assertOwner(t, "without hostPID", readTracer(t, tracer)[100], 0, false)

	failed = nil
	if err := tracer.addOlderProcesses(); err != nil {
		t.Fatalf("addOlderProcesses() error = %v", err)
	}
	got := readTracer(t, tracer)
	assertOwner(t, "open at start", got[100], 7, true)
	assertOwner(t, "replaced during the snapshot", got[200], 0, false)
	if len(got) != 3 {
		t.Errorf("Processes() = %v, want three processes", got)
	}
}

func TestEqualCallsAfterSwitch(t *testing.T) {
	const (
		function = "random_ioctl"
		waitCall = 0xC0184B0C
		calls    = 3
	)

	tracer := newTestTracer(t, t.TempDir(), nil)
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}
	spec.Programs[bpfProgKubenpuKfdFentry].AttachTo = function
	spec.Programs[bpfProgKubenpuKfdFexit].AttachTo = function

	objects, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: tracer.sharedMaps()})
	if err != nil {
		t.Fatalf("NewCollectionWithOptions() error = %v", err)
	}
	defer objects.Close()

	reader, err := ringbuf.NewReader(tracer.objs.KfdEvents)
	if err != nil {
		t.Fatalf("NewReader() error = %v", err)
	}
	defer reader.Close()

	file, err := os.Open("/dev/urandom")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer file.Close()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	attach := func(hook link.Link, err error) {
		t.Helper()

		if err != nil {
			t.Fatalf("failed to attach to %s: %v", function, err)
		}
		t.Cleanup(func() { _ = hook.Close() })
	}
	check := func(step string, hookType modhook.HookType, recorded int, skipped uint64) {
		t.Helper()

		settings := bpfModuleSettings{Hooks: [2]uint32{uint32(hookType)}}
		if err := tracer.objs.KfdConfig.Put(uint32(0), &settings); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
		for range calls {
			time.Sleep(time.Millisecond)
			unix.Syscall(unix.SYS_IOCTL, file.Fd(), waitCall, 0)
		}

		events := 0
		reader.SetDeadline(time.Now())
		_, err := reader.Read()
		for ; err == nil; _, err = reader.Read() {
			events++
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read() error = %v", err)
		}

		got, err := tracer.SkippedEvents()
		if err != nil || events != recorded || got != skipped {
			t.Errorf("%s: %d calls recorded, %d skipped, error %v, want %d recorded, %d skipped", step, events, got, err,
				recorded, skipped)
		}
	}

	attach(link.Kprobe(function, objects.Programs[bpfProgKubenpuKfdKprobe], nil))
	check("kprobe without a return", modhook.HookKprobe, 0, calls-1)

	attach(link.AttachTracing(link.TracingOptions{Program: objects.Programs[bpfProgKubenpuKfdFexit]}))
	attach(link.AttachTracing(link.TracingOptions{Program: objects.Programs[bpfProgKubenpuKfdFentry]}))
	check("switched to fentry", modhook.HookFentry, calls, calls)

	attach(link.Kretprobe(function, objects.Programs[bpfProgKubenpuKfdKretprobe], nil))
	check("switched back to kprobe", modhook.HookKprobe, calls, calls)
}

func TestCloseWithoutLoad(t *testing.T) {
	tracer := &Tracer{}

	for range 2 {
		if err := tracer.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}
}
