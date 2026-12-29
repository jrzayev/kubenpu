package modhook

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

func writeModule(t *testing.T, root, name string, files map[string]string, dirs ...string) {
	t.Helper()

	path := filepath.Join(root, name)
	for _, dir := range append(dirs, "") {
		if err := os.MkdirAll(filepath.Join(path, dir), 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}
	}
	for file, data := range files {
		if err := os.WriteFile(filepath.Join(path, file), []byte(data), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}
}

func TestReadModule(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "nvidia", map[string]string{"initstate": "live\n", "refcnt": "5\n"},
		"holders/nvidia_uvm", "holders/nvidia_modeset", "parameters")
	writeModule(t, root, "loading", map[string]string{"initstate": "coming\n", "refcnt": "1\n"}, "holders")
	writeModule(t, root, "permanent", map[string]string{"initstate": "live\n"}, "holders")
	writeModule(t, root, "broken", map[string]string{"initstate": "live\n", "refcnt": "many\n"}, "holders")
	writeModule(t, root, "nostate", nil, "holders")
	writeModule(t, root, "nostate_parameters", nil, "holders", "parameters")
	writeModule(t, root, "new", nil)
	writeModule(t, root, "builtin", nil, "parameters")
	if err := os.Symlink("nvidia", filepath.Join(root, "link")); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	tests := []struct {
		name      string
		users     int
		removable bool
		builtIn   bool
		missing   bool
		fails     bool
	}{
		{name: "nvidia", users: 3, removable: true},
		{name: "permanent"},
		{name: "builtin", builtIn: true},
		{name: "loading", missing: true},
		{name: "link", missing: true},
		{name: "absent", missing: true},
		{name: "nostate", missing: true},
		{name: "nostate_parameters", missing: true},
		{name: "new", missing: true},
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
			want := moduleState{id: state.id, users: tt.users, removable: tt.removable, builtIn: tt.builtIn}
			if state.id == 0 || state != want {
				t.Errorf("readModule() = %+v, want %+v and an id", state, want)
			}
		})
	}
}

func TestLoaded(t *testing.T) {
	root := t.TempDir()
	modules := []Module{{Name: "first"}, {Name: "second"}}
	if Loaded(root, modules) {
		t.Error("Loaded(no modules) = true, want false")
	}

	writeModule(t, root, "second", map[string]string{"initstate": "live\n", "refcnt": "0\n"})
	if !Loaded(root, modules) {
		t.Error("Loaded(second) = false, want true")
	}
}

func TestParseSymbols(t *testing.T) {
	const symbols = `ffffffff81000000 T _text
ffffffff81001000 t kfd_ioctl
ffffffff81002000 d kfd_data
ffffffffc0a01000 t nvidia_unlocked_ioctl	[nvidia]
ffffffffc0a02000 T nvidia_close	[nvidia]
ffffffffc0a03000 d nvidia_data	[nvidia]
ffffffffc0a04000 t uvm_unlocked_ioctl_entry	[nvidia_uvm]
ffffffffc0a05000 t other_function	[other]
`

	tests := []struct {
		module string
		want   []string
	}{
		{"nvidia", []string{"nvidia_close", "nvidia_unlocked_ioctl"}},
		{"", []string{"_text", "kfd_ioctl"}},
		{"absent", nil},
	}

	for _, tt := range tests {
		got, err := parseSymbols(strings.NewReader(symbols), tt.module)
		if err != nil {
			t.Fatalf("parseSymbols(%q) error = %v", tt.module, err)
		}

		var names []string
		for name := range got {
			names = append(names, name)
		}
		slices.Sort(names)
		if !slices.Equal(names, tt.want) {
			t.Errorf("parseSymbols(%q) = %v, want %v", tt.module, names, tt.want)
		}
	}
}

func TestAvailableHandlers(t *testing.T) {
	const first, release, second = "first_ioctl", "first_release", "second_ioctl"
	m := Module{Name: "test", Handlers: []Handler{{Ioctl: first, Release: release}, {Index: 1, Ioctl: second}}}

	tests := []struct {
		name    string
		symbols []string
		ioctls  []string
		release string
		missing []string
	}{
		{name: "all", symbols: []string{first, release, second}, ioctls: []string{first, second}, release: release},
		{name: "no second", symbols: []string{first, release}, ioctls: []string{first}, release: release, missing: []string{second}},
		{name: "no release", symbols: []string{first, second}, ioctls: []string{first, second}, missing: []string{release}},
		{name: "none", missing: []string{first, second}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handlers, missing := availableHandlers(m, func(symbol string) bool { return slices.Contains(tt.symbols, symbol) })

			var ioctls []string
			for _, h := range handlers {
				ioctls = append(ioctls, h.Ioctl)
			}
			if !slices.Equal(ioctls, tt.ioctls) || !slices.Equal(missing, tt.missing) {
				t.Errorf("availableHandlers() = %v, missing %v, want %v, missing %v", ioctls, missing, tt.ioctls, tt.missing)
			}
			if len(handlers) > 0 && handlers[0].Release != tt.release {
				t.Errorf("release = %q, want %q", handlers[0].Release, tt.release)
			}
		})
	}

	if m.Handlers[0].Release != release {
		t.Errorf("availableHandlers() changed the module table: release = %q", m.Handlers[0].Release)
	}
}

func TestHooks(t *testing.T) {
	h := Handler{Ioctl: "test_ioctl", Program: "ioctl", Release: "test_release", ReleaseProgram: "release"}

	tests := []struct {
		hookType HookType
		want     []Hook
	}{
		{HookFentry, []Hook{
			{Program: "release_fentry", Symbol: "test_release"},
			{Program: "ioctl_fexit", Symbol: "test_ioctl", Exit: true},
			{Program: "ioctl_fentry", Symbol: "test_ioctl"},
		}},
		{HookKprobe, []Hook{
			{Program: "release_kprobe", Symbol: "test_release"},
			{Program: "ioctl_kretprobe", Symbol: "test_ioctl", Exit: true},
			{Program: "ioctl_kprobe", Symbol: "test_ioctl"},
		}},
	}

	for _, tt := range tests {
		if got := h.Hooks(tt.hookType); !slices.Equal(got, tt.want) {
			t.Errorf("Hooks(%s) = %v, want %v", tt.hookType, got, tt.want)
		}

		withoutRelease := h
		withoutRelease.Release = ""
		if got := withoutRelease.Hooks(tt.hookType); !slices.Equal(got, tt.want[1:]) {
			t.Errorf("Hooks(%s) without release = %v, want %v", tt.hookType, got, tt.want[1:])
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
