package nvidia

import (
	"errors"
	"maps"
	"os"
	"slices"
	"strconv"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/jrzayev/kubenpu/pkg/loader"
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
)

func newMapsTracer(t *testing.T, snapshot func() ([]openfiles.Holder, error)) *Tracer {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("requires root to create eBPF maps")
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}
	spec.Programs = nil

	tracer := &Tracer{opts: Options{Snapshot: snapshot}}
	if err = spec.LoadAndAssign(&tracer.objs.bpfMaps, nil); err != nil {
		t.Fatalf("LoadAndAssign() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := tracer.objs.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	return tracer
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
		{"event", unsafe.Sizeof(bpfEvent{}), 56},
		{"nvidia_settings", unsafe.Sizeof(bpfNvidiaSettings{}), 16},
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

func TestDecodeEvent(t *testing.T) {
	raw := bpfEvent{
		Timestamp: 1, CgroupId: 2, DurationNs: 3, AllocBytes: 4, Tgid: 5, Cmd: 6, Minor: 255, Ret: -22, Major: 195, Kind: 2,
	}
	sample := unsafe.Slice((*byte)(unsafe.Pointer(&raw)), unsafe.Sizeof(raw))

	got, err := decodeEvent(sample)
	if err != nil {
		t.Fatalf("decodeEvent() error = %v", err)
	}
	want := loader.Event{
		Timestamp: 1, CgroupID: 2, DurationNs: 3, AllocBytes: 4, TGID: 5, Cmd: 6, Minor: 255, Ret: -22, Major: 195, Kind: 2,
	}
	if got != want {
		t.Errorf("decodeEvent() = %+v, want %+v", got, want)
	}

	if _, err = decodeEvent(sample[:len(sample)-1]); err == nil {
		t.Error("decodeEvent(short sample) error = nil, want error")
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

func TestKprobeOnly(t *testing.T) {
	tracer := &Tracer{opts: Options{KprobeOnly: true}}

	set, reason, err := tracer.attachFentry(&tracedModule{module: modules[0]})
	if set != nil || reason == "" || err != nil {
		t.Errorf("attachFentry() = %v, %q, %v, want no hooks and a reason", set, reason, err)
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
	tracer := &Tracer{modules: []*tracedModule{{module: modules[0]}}}
	if _, err := tracer.Memory(); !errors.Is(err, ErrMemoryNotTracked) {
		t.Errorf("Memory() error = %v, want %v", err, ErrMemoryNotTracked)
	}

	h := modules[0].handlers[0]
	h.release = ""
	tracer.modules[0].hooks = &hookSet{handlers: []handler{h}}
	if _, err := tracer.Memory(); !errors.Is(err, ErrMemoryNotTracked) {
		t.Errorf("Memory() without a close hook error = %v, want %v", err, ErrMemoryNotTracked)
	}
}

func TestConflict(t *testing.T) {
	official := &tracedModule{module: modules[0]}
	uvm := &tracedModule{module: modules[1]}
	other := &tracedModule{module: modules[2]}
	tracer := &Tracer{modules: []*tracedModule{official, uvm, other}}

	if got := tracer.conflict(other); got != "" {
		t.Errorf("conflict(nothing traced) = %q, want none", got)
	}

	official.hooks = &hookSet{hookType: HookKprobe, handlers: official.handlers}
	tracer.settings.Hooks[handlerRM] = uint32(HookKprobe)
	if got := tracer.conflict(other); got != "nvidia" {
		t.Errorf("conflict(nvidia traced) = %q, want nvidia", got)
	}
	if got := tracer.conflict(uvm); got != "" {
		t.Errorf("conflict(nvidia_uvm) = %q, want none", got)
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

func TestDeleteEntry(t *testing.T) {
	tracer := newMapsTracer(t, nil)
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

	tracer := newMapsTracer(t, nil)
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
	tracer := newMapsTracer(t, func() ([]openfiles.Holder, error) {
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
	if tracer.settings.KnownSinceNs != 0 {
		t.Errorf("known since = %d, want 0", tracer.settings.KnownSinceNs)
	}
}

func TestSeedWithoutSnapshot(t *testing.T) {
	before, err := clockNs(unix.CLOCK_BOOTTIME)
	if err != nil {
		t.Fatalf("clockNs() error = %v", err)
	}

	tracer := newMapsTracer(t, func() ([]openfiles.Holder, error) { return nil, errors.New("no host PID namespace") })
	if err = tracer.seed(); err != nil {
		t.Fatalf("seed() error = %v", err)
	}

	var settings bpfNvidiaSettings
	if err = tracer.objs.NvidiaConfig.Lookup(uint32(0), &settings); err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if settings.KnownSinceNs < before {
		t.Errorf("known since = %d, want at least %d", settings.KnownSinceNs, before)
	}
}

func TestCounters(t *testing.T) {
	tracer := newMapsTracer(t, nil)

	possible, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatalf("PossibleCPU() error = %v", err)
	}
	for key := range uint32(3) {
		values := make([]uint64, possible)
		for cpu := range values {
			values[cpu] = uint64(key) + 1
		}
		if err = tracer.objs.NvidiaCounters.Put(key, values); err != nil {
			t.Fatalf("Put() error = %v", err)
		}
	}

	for name, read := range map[string]func() (uint64, error){"dropped": tracer.DroppedEvents, "unreadable": tracer.UnreadableCalls} {
		want := uint64(possible) * map[string]uint64{"dropped": 1, "unreadable": 2}[name]
		if got, rerr := read(); rerr != nil || got != want {
			t.Errorf("%s = %d, %v, want %d", name, got, rerr, want)
		}
	}
}

func TestMergeHooks(t *testing.T) {
	none, fentry, kprobe := uint32(HookNone), uint32(HookFentry), uint32(HookKprobe)

	tests := []struct {
		name   string
		active []uint32
		hooks  []uint32
		want   []uint32
	}{
		{"first tracer", nil, []uint32{kprobe, none}, []uint32{kprobe, none}},
		{"agent after trace", []uint32{kprobe, kprobe}, []uint32{fentry, none}, []uint32{fentry, kprobe}},
		{"trace after agent", []uint32{fentry, none}, []uint32{kprobe, kprobe}, []uint32{fentry, kprobe}},
		{"both use kprobes", []uint32{kprobe, kprobe}, []uint32{kprobe, kprobe}, []uint32{kprobe, kprobe}},
		{"idle tracer", []uint32{fentry, kprobe}, []uint32{none, none}, []uint32{fentry, kprobe}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mergeHooks(tt.active, tt.hooks); !slices.Equal(got, tt.want) {
				t.Errorf("mergeHooks() = %v, want %v", got, tt.want)
			}
		})
	}
}
