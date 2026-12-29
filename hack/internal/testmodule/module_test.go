package testmodule

import (
	"context"
	"errors"
	"io/fs"
	"testing"
)

func TestModuleNotLoaded(t *testing.T) {
	const file = "kubenpu-missing"

	if Loaded(file) {
		t.Errorf("Loaded(%q) = true, want false", file)
	}
	if got, want := HookLog(file), "module kubenpu_missing traced with kprobe/kretprobe"; got != want {
		t.Errorf("HookLog() = %q, want %q", got, want)
	}
	if got, want := UnloadLog(file), "module kubenpu_missing unloaded"; got != want {
		t.Errorf("UnloadLog() = %q, want %q", got, want)
	}
	if err := Load(t.TempDir(), file, ""); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load() error = %v, want not exist", err)
	}
}

func TestUnloadStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := Unload(ctx, "kubenpu-missing")
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip("kernel has no module support")
	}
	if err != nil && !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Unload() error = %v, want nil or a permission error", err)
	}
}
