package loader

import (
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
	}

	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("sizeof(%s) = %d, want %d", tt.name, tt.got, tt.want)
		}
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

	l, loadErr := NewLoader(false)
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
