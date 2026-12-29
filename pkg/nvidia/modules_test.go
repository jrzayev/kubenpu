package nvidia

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/jrzayev/kubenpu/pkg/modhook"
)

func TestDriverLoaded(t *testing.T) {
	root := t.TempDir()
	if DriverLoaded(root) {
		t.Error("DriverLoaded(no modules) = true, want false")
	}

	path := filepath.Join(root, "nvidia_rs")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(path, "initstate"), []byte("live\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if !DriverLoaded(root) {
		t.Error("DriverLoaded(nvidia_rs) = false, want true")
	}
}

func TestPrograms(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}

	used := map[string]bool{"kubenpu_nvidia_process_exit": true}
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

	for name := range spec.Programs {
		if !used[name] {
			t.Errorf("program %s is not used", name)
		}
	}
}

func TestTracksRelease(t *testing.T) {
	for i, want := range []bool{true, false, true} {
		if got := tracksRelease(modules[i].Handlers); got != want {
			t.Errorf("tracksRelease(%s) = %v, want %v", modules[i].Name, got, want)
		}
	}

	h := modules[0].Handlers[0]
	h.Release = ""
	if tracksRelease([]modhook.Handler{h}) {
		t.Error("tracksRelease(no close hook) = true, want false")
	}
}
