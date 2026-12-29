package lsm

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

func TestAccessEventSize(t *testing.T) {
	if got := unsafe.Sizeof(bpfAccessEvent{}); got != 32 {
		t.Errorf("sizeof(access_event) = %d, want 32", got)
	}
}

func TestSpec(t *testing.T) {
	tests := []struct {
		mode    string
		allow   []string
		deny    []string
		enforce uint8
		unknown uint8
	}{
		{ModeEnforce, []string{"a"}, nil, 1, verdict(false)},
		{ModeAudit, nil, []string{"a"}, 0, verdict(true)},
	}

	for _, tt := range tests {
		spec, err := loadBpf()
		if err != nil {
			t.Fatalf("loadBpf() error = %v", err)
		}

		program := spec.Programs[bpfProgKubenpuFileOpen]
		if program == nil || program.Type != ebpf.LSM || program.AttachTo != "file_open" {
			t.Fatalf("program = %+v, want an LSM program for file_open", program)
		}

		policy, err := NewPolicy(tt.mode, tt.allow, tt.deny)
		if err != nil {
			t.Fatalf("NewPolicy() error = %v", err)
		}
		if err = configure(spec, policy); err != nil {
			t.Fatalf("configure() error = %v", err)
		}

		for name, want := range map[string]uint8{bpfVarEnforce: tt.enforce, bpfVarUnknownVerdict: tt.unknown} {
			var got uint8
			if err = spec.Variables[name].Get(&got); err != nil {
				t.Fatalf("Get(%s) error = %v", name, err)
			}
			if got != want {
				t.Errorf("%s in mode %s = %d, want %d", name, tt.mode, got, want)
			}
		}
	}
}

func TestCheckActive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lsm")

	if err := CheckActive(path); err == nil || errors.Is(err, ErrNotActive) {
		t.Errorf("CheckActive(missing) error = %v, want a read error", err)
	}

	tests := map[string]error{
		"lockdown,capability,bpf":   nil,
		"bpf,capability\n":          nil,
		"lockdown,capability,yama":  ErrNotActive,
		"capability,bpfilter,mybpf": ErrNotActive,
		"":                          ErrNotActive,
	}

	for active, want := range tests {
		if err := os.WriteFile(path, []byte(active), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}

		if err := CheckActive(path); !errors.Is(err, want) {
			t.Errorf("CheckActive(%q) error = %v, want %v", active, err, want)
		}
	}
}

func TestDecodeEvent(t *testing.T) {
	raw := bpfAccessEvent{CgroupId: 7, PodCgroupId: 5, Tgid: 42, Major: 226, Minor: 128, Known: 1}
	sample := unsafe.Slice((*byte)(unsafe.Pointer(&raw)), unsafe.Sizeof(raw))

	got, err := decodeEvent(sample)
	if err != nil {
		t.Fatalf("decodeEvent() error = %v", err)
	}

	if want := (Event{CgroupID: 7, PodCgroupID: 5, TGID: 42, Major: 226, Minor: 128, Known: true}); got != want {
		t.Errorf("decodeEvent() = %+v, want %+v", got, want)
	}

	if _, err = decodeEvent(sample[:8]); err == nil {
		t.Error("decodeEvent(short) error = nil, want error")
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
