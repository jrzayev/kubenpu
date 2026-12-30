package modhook

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

const testName = "test"

func newTestMap(t *testing.T, spec ebpf.MapSpec) *ebpf.Map {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("requires root to create eBPF maps")
	}

	m, err := ebpf.NewMap(&spec)
	if err != nil {
		t.Fatalf("NewMap() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := m.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	return m
}

func newTestTracer(suffix string, m *ebpf.Map) *Tracer {
	return &Tracer{opts: Options{Name: testName}, objects: Objects{Maps: map[string]*ebpf.Map{testName + suffix: m}}}
}

func TestKprobeOnly(t *testing.T) {
	tracer := &Tracer{opts: Options{KprobeOnly: true}}

	set, reason, err := tracer.attachFentry(&tracedModule{Module: Module{Name: "nvidia"}})
	if set != nil || reason == "" || err != nil {
		t.Errorf("attachFentry() = %v, %q, %v, want no hooks and a reason", set, reason, err)
	}
}

func TestConflict(t *testing.T) {
	first := &tracedModule{Module: Module{Name: "first", Handlers: []Handler{{Index: 0}}}}
	second := &tracedModule{Module: Module{Name: "second", Handlers: []Handler{{Index: 1}}}}
	both := &tracedModule{Module: Module{Name: "both", Handlers: []Handler{{Index: 0}, {Index: 1}}}}
	tracer := &Tracer{modules: []*tracedModule{first, second, both}}

	if got := tracer.conflict(both); got != "" {
		t.Errorf("conflict(nothing traced) = %q, want none", got)
	}
	if tracer.Traced() {
		t.Error("Traced() = true, want false")
	}

	first.hooks = &hookSet{hookType: HookKprobe, handlers: first.Handlers}
	tracer.settings.Hooks[0] = uint32(HookKprobe)
	if got := tracer.conflict(both); got != "first" {
		t.Errorf("conflict(first traced) = %q, want first", got)
	}
	if got := tracer.conflict(second); got != "" {
		t.Errorf("conflict(second) = %q, want none", got)
	}
	if got := tracer.Handlers(); !tracer.Traced() || !slices.Equal(got, first.Handlers) {
		t.Errorf("Handlers() = %v, want %v", got, first.Handlers)
	}
}

func TestHandover(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "used", map[string]string{"initstate": "live\n", "refcnt": "2\n"})
	writeModule(t, root, "idle", map[string]string{"initstate": "live\n", "refcnt": "1\n"})
	start := time.Now()

	tests := []struct {
		name    string
		from    HookType
		to      HookType
		module  string
		after   time.Duration
		retired bool
	}{
		{"kprobe to fentry, calls can still run", HookKprobe, HookFentry, "used", time.Minute - time.Second, true},
		{"kprobe to fentry, waited long enough", HookKprobe, HookFentry, "used", time.Minute, false},
		{"kprobe to fentry, nobody uses the module", HookKprobe, HookFentry, "idle", 0, false},
		{"fentry to kprobe, calls can still run", HookFentry, HookKprobe, "used", handoverDelay - time.Millisecond, true},
		{"fentry to kprobe, waited long enough", HookFentry, HookKprobe, "used", handoverDelay, false},
		{"fentry to kprobe, nobody uses the module", HookFentry, HookKprobe, "idle", 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, err := readModule(root, tt.module)
			if err != nil {
				t.Fatalf("readModule() error = %v", err)
			}

			symbols := map[string]struct{}{"ioctl": {}}
			tracer := &Tracer{opts: Options{ModulePath: root, Handover: time.Minute}}
			m := &tracedModule{
				Module:    Module{Name: tt.module},
				id:        state.id,
				hooks:     &hookSet{hookType: tt.to, symbols: symbols},
				retired:   &hookSet{hookType: tt.from, symbols: symbols},
				retiredAt: start,
			}
			if err = tracer.updateModule(m, start.Add(tt.after)); err != nil {
				t.Fatalf("updateModule() error = %v", err)
			}
			if got := m.retired != nil; got != tt.retired {
				t.Errorf("old hooks attached = %t, want %t", got, tt.retired)
			}
		})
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

func TestCounters(t *testing.T) {
	counters := newTestMap(t, ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 3})
	tracer := newTestTracer(countersMapSuffix, counters)

	possible, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatalf("PossibleCPU() error = %v", err)
	}
	for key := range uint32(3) {
		values := make([]uint64, possible)
		for cpu := range values {
			values[cpu] = uint64(key) + 1
		}
		if err = counters.Put(key, values); err != nil {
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

func TestSettings(t *testing.T) {
	config := newTestMap(t, ebpf.MapSpec{Name: testName + configMapSuffix, Type: ebpf.Array, KeySize: 4, ValueSize: 16, MaxEntries: 1})
	tracer := newTestTracer(configMapSuffix, config)

	if err := tracer.setHooks(&hookSet{hookType: HookFentry, handlers: []Handler{{Index: 1}}}); err != nil {
		t.Fatalf("setHooks() error = %v", err)
	}
	if err := tracer.SetKnownSince(7); err != nil {
		t.Fatalf("SetKnownSince() error = %v", err)
	}

	info, err := config.Info()
	if err != nil {
		t.Fatalf("Info() error = %v", err)
	}
	id, ok := info.ID()
	if !ok {
		t.Fatal("map has no id")
	}

	want := Settings{KnownSinceNs: 7, Hooks: [maxHandlers]uint32{0, uint32(HookFentry)}}
	if got, rerr := readSettings(id, testName+configMapSuffix); rerr != nil || got == nil || *got != want {
		t.Errorf("readSettings() = %v, %v, want %v", got, rerr, want)
	}
	if got, rerr := readSettings(id, "other"+configMapSuffix); rerr != nil || got != nil {
		t.Errorf("readSettings(other name) = %v, %v, want nothing", got, rerr)
	}
	if got, aerr := activeHooks(testName + configMapSuffix); aerr != nil || !slices.Equal(got, want.Hooks[:]) {
		t.Errorf("activeHooks() = %v, %v, want %v", got, aerr, want.Hooks)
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
