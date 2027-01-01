package loader

import (
	"errors"
	"os"
	"testing"
	"unsafe"
)

func TestBPFTypeSizes(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"event", unsafe.Sizeof(bpfEvent{}), 56},
		{"device_key", unsafe.Sizeof(bpfDeviceKey{}), 8},
		{"ioctl_key", unsafe.Sizeof(bpfIoctlKey{}), 8},
		{"ioctl_desc", unsafe.Sizeof(bpfIoctlDesc{}), 4},
		{"caller_key", unsafe.Sizeof(bpfCallerKey{}), 16},
		{"caller", unsafe.Sizeof(bpfCaller{}), 272},
		{"cgroup_path", unsafe.Sizeof(bpfCgroupPath{}), 772},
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
		CommHash: 7,
	}
	sample := unsafe.Slice((*byte)(unsafe.Pointer(&raw)), unsafe.Sizeof(raw))

	got, err := DecodeEvent(sample)
	if err != nil {
		t.Fatalf("DecodeEvent() error = %v", err)
	}
	want := Event{
		Timestamp: 1, CgroupID: 2, DurationNs: 3, AllocBytes: 4, TGID: 5, Cmd: 6, Minor: 255, Ret: -22, Major: 195, Kind: 2,
		CommHash: 7,
	}
	if got != want {
		t.Errorf("DecodeEvent() = %+v, want %+v", got, want)
	}

	if _, err = DecodeEvent(sample[:len(sample)-1]); err == nil {
		t.Error("DecodeEvent(short sample) error = nil, want error")
	}
}

func TestCloseWithoutLoad(t *testing.T) {
	l := &Loader{}

	if err := l.CloseReader(); err != nil {
		t.Errorf("CloseReader() error = %v, want nil", err)
	}

	if err := l.Close(); err != nil {
		t.Errorf("Close() error = %v, want nil", err)
	}

	if err := l.Close(); err != nil {
		t.Errorf("second Close() error = %v, want nil", err)
	}
}

func TestLoadAndAttach(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	l, loadErr := NewLoader(nil, false)
	if loadErr != nil {
		t.Fatalf("NewLoader() error = %v", loadErr)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})

	if err := l.AddDevice(226, 128, 1); err != nil {
		t.Fatalf("AddDevice() error = %v", err)
	}

	if err := l.AddIoctl(1, Ioctl{Nr: 0x69, Kind: 1}); err != nil {
		t.Fatalf("AddIoctl() error = %v", err)
	}

	if err := l.Attach(); err != nil {
		t.Fatalf("Attach() error = %v", err)
	}

	if err := l.Attach(); err != nil {
		t.Fatalf("second Attach() error = %v", err)
	}

	if err := l.CreateReader(); err != nil {
		t.Fatalf("CreateReader() error = %v", err)
	}

	dropped, dropErr := l.DroppedEvents()
	if dropErr != nil {
		t.Fatalf("DroppedEvents() error = %v", dropErr)
	}

	if dropped != 0 {
		t.Errorf("DroppedEvents() = %d, want 0", dropped)
	}

	if _, err := l.SkippedEvents(); err != nil {
		t.Errorf("SkippedEvents() error = %v", err)
	}
}

func TestDeviceLimit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	l, err := NewLoader(nil, false)
	if err != nil {
		t.Fatalf("NewLoader() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := l.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	limit := l.bpfObjects.Devices.MaxEntries()
	for minor := range limit {
		if err = l.AddDevice(226, minor, 1); err != nil {
			t.Fatalf("AddDevice(%d) error = %v", minor, err)
		}
	}

	if err = l.AddDevice(226, limit, 1); !errors.Is(err, ErrDeviceLimit) {
		t.Errorf("AddDevice() over the limit error = %v, want %v", err, ErrDeviceLimit)
	}
	if err = l.AddDevice(226, 0, 2); err != nil {
		t.Errorf("AddDevice() of a known device error = %v, want nil", err)
	}
}
