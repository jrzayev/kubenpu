package nvidia

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/modhook"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"golang.org/x/sys/unix"
)

const (
	testClient    = 0xC1D00001
	testDevice    = 0x5C000001
	testSubdevice = 0x5C000002
	testMemory    = 0x5C000010
	testFile      = uint64(0xFFFF000000001000)
	testTGID      = 42
	testCgroup    = 100

	testControlCall = 0xC020462A
	testAllocCall   = 0xC030462B
)

func newTestTracer(t *testing.T, snapshot func() ([]openfiles.Holder, error)) *Tracer {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	tracer, err := New(Options{ModulePath: t.TempDir(), Changed: func() {}, Snapshot: snapshot})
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

func readSettings(t *testing.T, tracer *Tracer) modhook.Settings {
	t.Helper()

	var settings modhook.Settings
	if err := tracer.objs.NvidiaConfig.Lookup(uint32(0), &settings); err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}

	return settings
}

func testState() memoryState {
	client := bpfNvidiaObjectKey{ClientCreatedNs: 10, Client: testClient}
	key := func(object uint32) bpfNvidiaObjectKey {
		k := client
		k.Object = object
		return k
	}

	return memoryState{
		files: map[uint64]bpfNvidiaFile{testFile: {CreatedNs: 5, CgroupId: testCgroup, Tgid: testTGID}},
		processes: map[uint32]bpfNvidiaProcess{
			testTGID: {StartNs: 1, CgroupId: testCgroup},
		},
		clients: map[uint32]bpfNvidiaClient{
			testClient: {CreatedNs: 10, File: testFile, FileCreatedNs: 5, ProcessStartNs: 1, CgroupId: testCgroup, Tgid: testTGID},
		},
		objects: map[bpfNvidiaObjectKey]bpfNvidiaObject{
			key(testDevice):    {CreatedNs: 11, ParentCreatedNs: 10},
			key(testSubdevice): {CreatedNs: 12, ParentCreatedNs: 11, Parent: testDevice},
			key(testMemory): {
				CreatedNs: 13, ParentCreatedNs: 12, Parent: testSubdevice, Size: 4096,
				MemoryCreatedNs: 13, MemoryClient: testClient, MemoryObject: testMemory,
			},
		},
	}
}

func fillMaps(t *testing.T, tracer *Tracer, s memoryState) {
	t.Helper()

	var errs []error
	for key, value := range s.objects {
		errs = append(errs, tracer.objs.NvidiaObjects.Put(&key, &value))
	}
	for key, value := range s.clients {
		errs = append(errs, tracer.objs.NvidiaClients.Put(&key, &value))
	}
	for key, value := range s.files {
		errs = append(errs, tracer.objs.NvidiaFiles.Put(&key, &value))
	}
	for key, value := range s.processes {
		errs = append(errs, tracer.objs.NvidiaProcesses.Put(&key, &value))
	}
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("Put() error = %v", err)
	}
}

func readState(t *testing.T, tracer *Tracer) memoryState {
	t.Helper()

	s, err := tracer.readMemory()
	if err != nil {
		t.Fatalf("readMemory() error = %v", err)
	}

	return s
}

func TestBPFTypeSizes(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"module_settings", unsafe.Sizeof(bpfModuleSettings{}), unsafe.Sizeof(modhook.Settings{})},
		{"nvidia_file", unsafe.Sizeof(bpfNvidiaFile{}), 24},
		{"nvidia_process", unsafe.Sizeof(bpfNvidiaProcess{}), 24},
		{"nvidia_client", unsafe.Sizeof(bpfNvidiaClient{}), 48},
		{"nvidia_object_key", unsafe.Sizeof(bpfNvidiaObjectKey{}), 16},
		{"nvidia_object", unsafe.Sizeof(bpfNvidiaObject{}), 48},
	}

	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("sizeof(%s) = %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}

func TestMemoryState(t *testing.T) {
	owner := Process{CgroupID: testCgroup, TGID: testTGID}
	memory := bpfNvidiaObjectKey{ClientCreatedNs: 10, Client: testClient, Object: testMemory}
	subdevice := bpfNvidiaObjectKey{ClientCreatedNs: 10, Client: testClient, Object: testSubdevice}

	tests := []struct {
		name    string
		change  func(s memoryState)
		bytes   uint64
		process Unknown
		exited  bool
	}{
		{name: "held", change: func(memoryState) {}, bytes: 4096},
		{name: "object freed", change: func(s memoryState) { delete(s.objects, memory) }},
		{name: "parent freed", change: func(s memoryState) { delete(s.objects, subdevice) }},
		{name: "parent handle reused", change: func(s memoryState) {
			parent := s.objects[subdevice]
			parent.CreatedNs = 99
			s.objects[subdevice] = parent
		}},
		{name: "client freed", change: func(s memoryState) { delete(s.clients, testClient) }},
		{name: "client handle reused", change: func(s memoryState) {
			client := s.clients[testClient]
			client.CreatedNs = 99
			s.clients[testClient] = client
		}},
		{name: "file closed", change: func(s memoryState) { delete(s.files, testFile) }},
		{name: "file pointer reused", change: func(s memoryState) {
			s.files[testFile] = bpfNvidiaFile{CreatedNs: 99, CgroupId: testCgroup, Tgid: testTGID}
		}},
		{name: "process exited", change: func(s memoryState) { delete(s.processes, testTGID) }, exited: true},
		{name: "process id reused", change: func(s memoryState) {
			s.processes[testTGID] = bpfNvidiaProcess{StartNs: 99, CgroupId: testCgroup}
		}},
		{name: "call lost", change: func(s memoryState) {
			s.processes[testTGID] = bpfNvidiaProcess{StartNs: 1, CgroupId: testCgroup, Unknown: uint32(UnknownCallLost)}
		}, bytes: 4096, process: UnknownCallLost},
		{name: "second file opened before the agent", change: func(s memoryState) {
			s.files[testFile+1] = bpfNvidiaFile{CgroupId: testCgroup, Tgid: testTGID, Old: 1}
		}, bytes: 4096, process: UnknownOpenedBefore},
		{name: "parents in a loop", change: func(s memoryState) {
			parent := s.objects[subdevice]
			parent.Parent, parent.ParentCreatedNs = testSubdevice, parent.CreatedNs
			s.objects[subdevice] = parent
		}},
		{name: "no memory object", change: func(s memoryState) {
			object := s.objects[memory]
			object.MemoryCreatedNs = 0
			s.objects[memory] = object
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := testState()
			tt.change(s)
			got := s.memory()

			var want []Allocation
			if tt.bytes > 0 {
				id := AllocationID{Client: testClient, Object: testMemory, CreatedNs: 13}
				want = []Allocation{{ID: id, Process: owner, Bytes: tt.bytes}}
			}
			if !slices.Equal(got.Allocations, want) {
				t.Errorf("allocations = %+v, want %+v", got.Allocations, want)
			}

			processes := map[Process]Unknown{owner: tt.process}
			if tt.exited {
				processes = map[Process]Unknown{}
			}
			if !maps.Equal(got.Processes, processes) {
				t.Errorf("processes = %v, want %v", got.Processes, processes)
			}
		})
	}
}

func TestAllocated(t *testing.T) {
	first, second := AllocationID{Object: 1}, AllocationID{Object: 2}
	a, b, c, d := Process{TGID: 1}, Process{TGID: 2}, Process{TGID: 3}, Process{TGID: 4}

	memory := Memory{
		Processes: map[Process]Unknown{a: Known, b: Known, c: UnknownCallLost, d: Known},
		Allocations: []Allocation{
			{ID: first, Process: a, Bytes: 100},
			{ID: second, Process: a, Bytes: 10},
			{ID: first, Process: b, Bytes: 100},
			{ID: first, Process: c, Bytes: 100},
			{ID: first, Process: Process{TGID: 9}, Bytes: 100},
		},
	}

	tests := []struct {
		name  string
		owner func(process Process) (string, bool)
		want  map[string]uint64
	}{
		{
			"one owner for each process",
			func(process Process) (string, bool) { return strconv.Itoa(int(process.TGID)), true },
			map[string]uint64{"1": 110, "2": 100, "4": 0},
		},
		{
			"shared memory counted once",
			func(process Process) (string, bool) { return "pod", process == a || process == b },
			map[string]uint64{"pod": 110},
		},
		{
			"unknown process",
			func(process Process) (string, bool) { return "pod", process == a || process == c },
			map[string]uint64{},
		},
		{
			"no owner",
			func(Process) (string, bool) { return "", false },
			map[string]uint64{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Allocated(memory, tt.owner); !maps.Equal(got, tt.want) {
				t.Errorf("Allocated() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestUnknownString(t *testing.T) {
	seen := make(map[string]Unknown)

	for _, reason := range []Unknown{Known, UnknownStartedBefore, UnknownClient, UnknownCallLost, UnknownOpenedBefore} {
		text := reason.String()
		if other, ok := seen[text]; ok || text == "" {
			t.Errorf("Unknown(%d).String() = %q, same as %d", reason, text, other)
		}
		seen[text] = reason
	}
}

func TestMemoryNotTracked(t *testing.T) {
	tracer := &Tracer{Tracer: &modhook.Tracer{}}
	if _, err := tracer.Memory(); !errors.Is(err, ErrMemoryNotTracked) {
		t.Errorf("Memory() error = %v, want %v", err, ErrMemoryNotTracked)
	}
}

func TestCloseWithoutLoad(t *testing.T) {
	tracer := &Tracer{}

	for range 2 {
		if err := tracer.Close(); err != nil {
			t.Errorf("Close() error = %v, want nil", err)
		}
	}
}

func TestCallsDuringAttach(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	path := t.TempDir()
	if err := os.MkdirAll(filepath.Join(path, "random", "parameters"), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	file, err := os.Open("/dev/urandom")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer file.Close()

	saved := modules
	defer func() { modules = saved }()
	modules = []modhook.Module{{
		Name:     "random",
		Handlers: []modhook.Handler{{Index: handlerRM, Ioctl: "random_ioctl", Program: programsRM}},
	}}

	for _, hookType := range []modhook.HookType{modhook.HookFentry, modhook.HookKprobe} {
		t.Run(hookType.String(), func(t *testing.T) {
			tracer, err := New(Options{ModulePath: path, KprobeOnly: hookType == modhook.HookKprobe, Changed: func() {}})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer tracer.Close()

			var calls atomic.Uint64
			var stopped atomic.Bool
			var wg sync.WaitGroup
			wg.Go(func() {
				var argument [48]byte
				for !stopped.Load() {
					unix.Syscall(unix.SYS_IOCTL, file.Fd(), testAllocCall, uintptr(unsafe.Pointer(&argument[0])))
					calls.Add(1)
				}
			})
			defer wg.Wait()
			defer stopped.Store(true)

			skippedAfter := func(more uint64) uint64 {
				for last := calls.Load() + more; calls.Load() < last; {
					time.Sleep(time.Millisecond)
				}
				skipped, serr := tracer.SkippedEvents()
				if serr != nil {
					t.Fatalf("SkippedEvents() error = %v", serr)
				}
				return skipped
			}

			skippedAfter(1)
			before := calls.Load()
			if err = tracer.Update(time.Now()); err != nil {
				t.Fatalf("Update() error = %v", err)
			}
			during := calls.Load() - before

			skipped := skippedAfter(2)
			t.Logf("%d of %d calls skipped", skipped, during)
			if skipped > during/4 {
				t.Errorf("%d of %d calls skipped while the hooks were attached", skipped, during)
			}
			if got := skippedAfter(10000); got != skipped {
				t.Errorf("%d calls skipped after the hooks were attached, want none", got-skipped)
			}

			settings := readSettings(t, tracer)
			if got := settings.Hooks[handlerRM]; got != uint32(hookType) {
				t.Errorf("hook type = %d, want %d", got, hookType)
			}
			process := readState(t, tracer).processes[uint32(os.Getpid())]
			if got := Unknown(process.Unknown); skipped > 0 && got != UnknownCallLost {
				t.Errorf("memory of the process is %q, want %q", got, UnknownCallLost)
			}
		})
	}
}

func TestCallers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	path := t.TempDir()
	if err := os.MkdirAll(filepath.Join(path, "random", "parameters"), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	file, err := os.Open("/dev/urandom")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer file.Close()
	ownName, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	ownCgroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	saved := modules
	defer func() { modules = saved }()
	modules = []modhook.Module{{
		Name:     "random",
		Handlers: []modhook.Handler{{Index: handlerRM, Ioctl: "random_ioctl", Program: programsRM}},
	}}

	names, err := loader.NewCallers()
	if err != nil {
		t.Fatalf("NewCallers() error = %v", err)
	}
	defer names.Close()
	paths, err := loader.NewCgroupPaths("/sys/fs/cgroup")
	if err != nil {
		t.Fatalf("NewCgroupPaths() error = %v", err)
	}
	defer paths.Close()

	tests := []struct {
		name       string
		kprobeOnly bool
		callers    *loader.Callers
	}{
		{"fentry with names", false, names},
		{"kprobe with names", true, names},
		{"fentry with cgroup paths", false, paths},
		{"kprobe with cgroup paths", true, paths},
		{"fentry without the map", false, nil},
		{"kprobe without the map", true, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tracer, err := New(Options{ModulePath: path, KprobeOnly: tt.kprobeOnly, Callers: tt.callers, Changed: func() {}})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer tracer.Close()
			if err = tracer.Update(time.Now()); err != nil {
				t.Fatalf("Update() error = %v", err)
			}

			var stopped atomic.Bool
			var calls sync.WaitGroup
			calls.Go(func() {
				for !stopped.Load() {
					unix.Syscall(unix.SYS_IOCTL, file.Fd(), testControlCall, 0)
					time.Sleep(time.Millisecond)
				}
			})
			event, err := tracer.ReadEvent()
			for err == nil && event.TGID != uint32(os.Getpid()) {
				event, err = tracer.ReadEvent()
			}
			stopped.Store(true)
			calls.Wait()
			if err != nil {
				t.Fatalf("ReadEvent() error = %v", err)
			}

			wantComm, wantPath := "", ""
			switch tt.callers {
			case names:
				wantComm = strings.TrimSpace(string(ownName))
			case paths:
				wantPath = strings.TrimPrefix(strings.TrimSpace(string(ownCgroup)), "0::/")
			}
			comm, _, _ := tt.callers.Lookup(event.CgroupID, event.TGID)
			cgroup, _ := tt.callers.CgroupPath(event.CgroupID)
			if comm != wantComm || cgroup != wantPath {
				t.Errorf("kept name %q and cgroup %q, want %q and %q", comm, cgroup, wantComm, wantPath)
			}
			if got := event.CommHash != 0; got != (wantComm != "") {
				t.Errorf("CommHash = %#x, want a hash: %v", event.CommHash, wantComm != "")
			}
		})
	}
}

func TestCallBeforeSettings(t *testing.T) {
	const program = "kubenpu_nvidia_rm_kprobe"

	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}
	maps.DeleteFunc(spec.Programs, func(name string, _ *ebpf.ProgramSpec) bool { return name != program })

	objects, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection() error = %v", err)
	}
	defer objects.Close()

	hook, err := link.Kprobe("random_ioctl", objects.Programs[program], nil)
	if err != nil {
		t.Fatalf("Kprobe() error = %v", err)
	}
	defer hook.Close()

	file, err := os.Open("/dev/urandom")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer file.Close()

	tgid := uint32(os.Getpid())
	processes := objects.Maps["nvidia_processes"]
	var process bpfNvidiaProcess

	unix.Syscall(unix.SYS_IOCTL, file.Fd(), testControlCall, 0)
	if err = processes.Lookup(&tgid, &process); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("Lookup() after a control call error = %v, want %v", err, ebpf.ErrKeyNotExist)
	}

	unix.Syscall(unix.SYS_IOCTL, file.Fd(), testAllocCall, 0)
	if err = processes.Lookup(&tgid, &process); err != nil {
		t.Fatalf("Lookup() after an allocation error = %v", err)
	}
	if got := Unknown(process.Unknown); got != UnknownCallLost {
		t.Errorf("memory of the process is %q, want %q", got, UnknownCallLost)
	}
}

func TestDeleteEntry(t *testing.T) {
	tracer := newTestTracer(t, nil)
	files := tracer.objs.NvidiaFiles
	read := bpfNvidiaFile{CreatedNs: 1, Tgid: 7}
	newer := bpfNvidiaFile{CreatedNs: 2, Tgid: 8}

	if err := deleteEntry(files, testFile, read); err != nil {
		t.Errorf("deleteEntry(absent) error = %v, want nil", err)
	}

	for _, tt := range []struct {
		name string
		now  bpfNvidiaFile
		kept bool
	}{
		{"same value", read, false},
		{"changed since it was read", newer, true},
	} {
		if err := files.Put(new(testFile), &tt.now); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
		if err := deleteEntry(files, testFile, read); err != nil {
			t.Fatalf("%s: deleteEntry() error = %v", tt.name, err)
		}

		var got bpfNvidiaFile
		err := files.Lookup(new(testFile), &got)
		if kept := err == nil; kept != tt.kept || (kept && got != tt.now) {
			t.Errorf("%s: entry = %+v, error %v, want kept %v", tt.name, got, err, tt.kept)
		}
	}
}

func TestDeleteDead(t *testing.T) {
	const deadClient = testClient + 1

	s := testState()
	s.clients[deadClient] = bpfNvidiaClient{CreatedNs: 20, File: testFile + 8, FileCreatedNs: 19, ProcessStartNs: 1, Tgid: testTGID}
	dead := bpfNvidiaObjectKey{ClientCreatedNs: 20, Client: deadClient, Object: testDevice}
	s.objects[dead] = bpfNvidiaObject{CreatedNs: 21, ParentCreatedNs: 20}
	recent := bpfNvidiaObjectKey{ClientCreatedNs: 30, Client: deadClient, Object: testDevice}
	s.objects[recent] = bpfNvidiaObject{CreatedNs: 1000, ParentCreatedNs: 30}

	tracer := newTestTracer(t, nil)
	fillMaps(t, tracer, s)
	if err := tracer.deleteDead(readState(t, tracer), 1000); err != nil {
		t.Fatalf("deleteDead() error = %v", err)
	}

	delete(s.clients, deadClient)
	delete(s.objects, dead)
	got := readState(t, tracer)
	if !maps.Equal(got.objects, s.objects) || !maps.Equal(got.clients, s.clients) || !maps.Equal(got.files, s.files) {
		t.Errorf("maps after deleteDead() = %+v, want %+v", got, s)
	}

	if err := tracer.clearMemory(); err != nil {
		t.Fatalf("clearMemory() error = %v", err)
	}
	got = readState(t, tracer)
	if left := len(got.objects) + len(got.clients) + len(got.files) + len(got.processes); left != 0 {
		t.Errorf("%d entries left after clearMemory(), want none", left)
	}
}

func TestSeed(t *testing.T) {
	const stays, closed, tracked = uint64(1), uint64(2), uint64(3)
	holder := func(file uint64) openfiles.Holder {
		return openfiles.Holder{File: file, CgroupID: testCgroup, TGID: uint32(file)}
	}

	calls := 0
	tracer := newTestTracer(t, func() ([]openfiles.Holder, error) {
		calls++
		if calls == 1 {
			return []openfiles.Holder{holder(stays), holder(closed), holder(tracked)}, nil
		}
		return []openfiles.Holder{holder(stays), holder(tracked)}, nil
	})

	known := bpfNvidiaFile{CreatedNs: 9, CgroupId: testCgroup, Tgid: 3}
	if err := tracer.objs.NvidiaFiles.Put(new(tracked), &known); err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	if err := tracer.seed(); err != nil {
		t.Fatalf("seed() error = %v", err)
	}

	want := map[uint64]bpfNvidiaFile{stays: {CgroupId: testCgroup, Tgid: 1, Old: 1}, tracked: known}
	if got := readState(t, tracer).files; !maps.Equal(got, want) {
		t.Errorf("files = %+v, want %+v", got, want)
	}
	if settings := readSettings(t, tracer); settings.KnownSinceNs != 0 {
		t.Errorf("known since = %d, want 0", settings.KnownSinceNs)
	}
}

func TestSeedReadsAgain(t *testing.T) {
	const stays, closed = uint64(1), uint64(2)
	holders := []openfiles.Holder{
		{File: stays, CgroupID: testCgroup, TGID: 1},
		{File: closed, CgroupID: testCgroup, TGID: 2},
	}

	reads := 0
	tracer := newTestTracer(t, func() ([]openfiles.Holder, error) {
		reads++
		switch reads {
		case 1:
			return holders, nil
		case 2, 3:
			return nil, errors.New("iterator failed")
		}
		return holders[:1], nil
	})

	if err := tracer.seed(); err == nil {
		t.Error("seed() error = nil, want the error of the second read")
	}

	checked := map[uint64]bpfNvidiaFile{stays: {CgroupId: testCgroup, Tgid: 1, Old: 1}}
	unchecked := maps.Clone(checked)
	unchecked[closed] = bpfNvidiaFile{CgroupId: testCgroup, Tgid: 2, Old: 1}

	for _, tt := range []struct {
		name  string
		fails bool
		files map[uint64]bpfNvidiaFile
	}{
		{"read fails again", true, unchecked},
		{"read works", false, checked},
		{"nothing left to check", false, checked},
	} {
		if err := tracer.Update(time.Now()); (err != nil) != tt.fails {
			t.Errorf("%s: Update() error = %v, want an error %v", tt.name, err, tt.fails)
		}
		if got := readState(t, tracer).files; !maps.Equal(got, tt.files) {
			t.Errorf("%s: files = %+v, want %+v", tt.name, got, tt.files)
		}
	}
	if reads != 4 {
		t.Errorf("open devices were read %d times, want 4", reads)
	}
}

func TestSeedWithoutSnapshot(t *testing.T) {
	before, err := modhook.ClockNs(unix.CLOCK_BOOTTIME)
	if err != nil {
		t.Fatalf("ClockNs() error = %v", err)
	}

	tracer := newTestTracer(t, func() ([]openfiles.Holder, error) { return nil, errors.New("no host PID namespace") })
	if err = tracer.seed(); err != nil {
		t.Fatalf("seed() error = %v", err)
	}

	if settings := readSettings(t, tracer); settings.KnownSinceNs < before {
		t.Errorf("known since = %d, want at least %d", settings.KnownSinceNs, before)
	}
}
