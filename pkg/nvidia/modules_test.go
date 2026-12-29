package nvidia

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func writeModule(t *testing.T, root, name string, files map[string]string, holders ...string) {
	t.Helper()

	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Join(path, "holders"), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	for file, data := range files {
		if err := os.WriteFile(filepath.Join(path, file), []byte(data), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}
	for _, holder := range holders {
		if err := os.Mkdir(filepath.Join(path, "holders", holder), 0o755); err != nil {
			t.Fatalf("Mkdir() error = %v", err)
		}
	}
}

func TestReadModule(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "nvidia", map[string]string{"initstate": "live\n", "refcnt": "5\n"}, "nvidia_uvm", "nvidia_modeset")
	writeModule(t, root, "loading", map[string]string{"initstate": "coming\n", "refcnt": "1\n"})
	writeModule(t, root, "permanent", map[string]string{"initstate": "live\n"})
	writeModule(t, root, "broken", map[string]string{"initstate": "live\n", "refcnt": "many\n"})
	writeModule(t, root, "nostate", nil)
	if err := os.Symlink("nvidia", filepath.Join(root, "link")); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	tests := []struct {
		name      string
		users     int
		removable bool
		missing   bool
		fails     bool
	}{
		{name: "nvidia", users: 3, removable: true},
		{name: "permanent"},
		{name: "loading", missing: true},
		{name: "link", missing: true},
		{name: "absent", missing: true},
		{name: "nostate", missing: true},
		{name: "broken", fails: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, err := readModule(root, tt.name)
			if tt.missing || tt.fails {
				if err == nil || errors.Is(err, fs.ErrNotExist) != tt.missing {
					t.Errorf("readModule() error = %v, want not exist %v", err, tt.missing)
				}
				return
			}

			if err != nil {
				t.Fatalf("readModule() error = %v", err)
			}
			if state.id == 0 || state.users != tt.users || state.removable != tt.removable {
				t.Errorf("readModule() = %+v, want users %d, removable %v and an id", state, tt.users, tt.removable)
			}
		})
	}
}

func TestDriverLoaded(t *testing.T) {
	root := t.TempDir()
	if DriverLoaded(root) {
		t.Error("DriverLoaded(no modules) = true, want false")
	}

	writeModule(t, root, "nvidia_rs", map[string]string{"initstate": "live\n", "refcnt": "0\n"})
	if !DriverLoaded(root) {
		t.Error("DriverLoaded(nvidia_rs) = false, want true")
	}
}

func TestParseSymbols(t *testing.T) {
	const symbols = `ffffffff81000000 T _text
ffffffffc0a01000 t nvidia_unlocked_ioctl	[nvidia]
ffffffffc0a02000 T nvidia_close	[nvidia]
ffffffffc0a03000 d nvidia_data	[nvidia]
ffffffffc0a04000 t uvm_unlocked_ioctl_entry	[nvidia_uvm]
ffffffffc0a05000 t other_function	[other]
`

	got, err := parseSymbols(strings.NewReader(symbols), "nvidia")
	if err != nil {
		t.Fatalf("parseSymbols() error = %v", err)
	}

	names := make([]string, 0, len(got))
	for name := range got {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"nvidia_close", "nvidia_unlocked_ioctl"}; !slices.Equal(names, want) {
		t.Errorf("parseSymbols() = %v, want %v", names, want)
	}
}

func TestAvailableHandlers(t *testing.T) {
	m := modules[2]
	const rm, release, uvm = "nv_rs_rmapi_ioctl_entry", "nv_rs_rmapi_release_entry", "nv_rs_uvm_ioctl_entry"

	tests := []struct {
		name    string
		symbols []string
		ioctls  []string
		release string
		missing []string
	}{
		{name: "all", symbols: []string{rm, release, uvm}, ioctls: []string{rm, uvm}, release: release},
		{name: "no uvm", symbols: []string{rm, release}, ioctls: []string{rm}, release: release, missing: []string{uvm}},
		{name: "no release", symbols: []string{rm, uvm}, ioctls: []string{rm, uvm}, missing: []string{release}},
		{name: "none", missing: []string{rm, uvm}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handlers, missing := availableHandlers(m, func(symbol string) bool { return slices.Contains(tt.symbols, symbol) })

			var ioctls []string
			for _, h := range handlers {
				ioctls = append(ioctls, h.ioctl)
			}
			if !slices.Equal(ioctls, tt.ioctls) || !slices.Equal(missing, tt.missing) {
				t.Errorf("availableHandlers() = %v, missing %v, want %v, missing %v", ioctls, missing, tt.ioctls, tt.missing)
			}
			if len(handlers) > 0 && handlers[0].release != tt.release {
				t.Errorf("release = %q, want %q", handlers[0].release, tt.release)
			}
		})
	}

	if m.handlers[0].release != release {
		t.Errorf("availableHandlers() changed the module table: release = %q", m.handlers[0].release)
	}
}

func TestHooks(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}

	used := map[string]bool{"kubenpu_nvidia_process_exit": true}
	for _, m := range modules {
		for _, h := range m.handlers {
			for _, hookType := range []HookType{HookFentry, HookKprobe} {
				hooks := h.hooks(hookType)

				var order []string
				for _, hook := range hooks {
					program, ok := spec.Programs[hook.program]
					if !ok {
						t.Fatalf("%s: program %s not found", m.name, hook.program)
					}
					if isTracing := program.Type == ebpf.Tracing; isTracing != (hookType == HookFentry) {
						t.Errorf("%s: program %s has type %s", hookType, hook.program, program.Type)
					}

					used[hook.program] = true
					order = append(order, hook.symbol)
				}

				want := []string{h.ioctl, h.ioctl}
				if h.release != "" {
					want = append([]string{h.release}, want...)
				}
				if !slices.Equal(order, want) {
					t.Errorf("%s %s: symbols = %v, want %v", m.name, hookType, order, want)
				}
				if last := hooks[len(hooks)-1]; last.exit || !hooks[len(hooks)-2].exit {
					t.Errorf("%s %s: the entry hook is not attached last", m.name, hookType)
				}
			}
		}
	}

	for name := range spec.Programs {
		if !used[name] {
			t.Errorf("program %s is not used", name)
		}
	}
}

func TestPins(t *testing.T) {
	symbols := map[string]struct{}{"nvidia_unlocked_ioctl": {}, "nvidia_close": {}}
	programs := make([]*ebpf.Program, 3)

	tests := []struct {
		name              string
		set               *hookSet
		programsPinModule bool
		want              int
	}{
		{"none", nil, true, 0},
		{"kprobe", &hookSet{hookType: HookKprobe, symbols: symbols, programs: programs}, true, 0},
		{"fentry, one per function", &hookSet{hookType: HookFentry, symbols: symbols, programs: programs}, false, 2},
		{"fentry, one per program", &hookSet{hookType: HookFentry, symbols: symbols, programs: programs}, true, 3},
	}

	for _, tt := range tests {
		if got := tt.set.pins(tt.programsPinModule); got != tt.want {
			t.Errorf("%s: pins() = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestHookTypeString(t *testing.T) {
	for hookType, want := range map[HookType]string{HookNone: "none", HookFentry: "fentry", HookKprobe: "kprobe", 9: "none"} {
		if got := hookType.String(); got != want {
			t.Errorf("HookType(%d).String() = %q, want %q", hookType, got, want)
		}
	}
}
