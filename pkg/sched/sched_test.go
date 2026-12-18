package sched

import (
	"errors"
	"testing"
	"time"
)

func TestNewRejectsInvalidHintTTL(t *testing.T) {
	tests := []time.Duration{
		0,
		-time.Second,
		MaxHintTTL + time.Nanosecond,
	}

	for _, ttl := range tests {
		s, err := New(Options{HintTTL: ttl})
		if err == nil {
			t.Errorf("New(HintTTL=%s) error = nil, want error", ttl)
		}

		if s != nil {
			t.Errorf("New(HintTTL=%s) scheduler = %v, want nil", ttl, s)
		}
	}
}

func TestAddDeviceRejectsInvalidNode(t *testing.T) {
	s := &Scheduler{}

	for _, node := range []int{-1, MaxNode + 1} {
		err := s.AddDevice(226, 128, 1, node)
		if err == nil {
			t.Errorf("AddDevice(node=%d) error = nil, want error", node)
		}

		if errors.Is(err, ErrClosed) {
			t.Errorf("AddDevice(node=%d) error = ErrClosed, want invalid node error", node)
		}
	}
}

func TestClosedScheduler(t *testing.T) {
	s := &Scheduler{closed: true}

	if err := s.AddDevice(226, 128, 1, 0); !errors.Is(err, ErrClosed) {
		t.Errorf("AddDevice() error = %v, want ErrClosed", err)
	}

	if err := s.AddIoctl(1, 0x69, 1); !errors.Is(err, ErrClosed) {
		t.Errorf("AddIoctl() error = %v, want ErrClosed", err)
	}

	if err := s.Attach(); !errors.Is(err, ErrClosed) {
		t.Errorf("Attach() error = %v, want ErrClosed", err)
	}

	if _, err := s.Stats(); !errors.Is(err, ErrClosed) {
		t.Errorf("Stats() error = %v, want ErrClosed", err)
	}

	if _, _, err := s.Exited(); !errors.Is(err, ErrClosed) {
		t.Errorf("Exited() error = %v, want ErrClosed", err)
	}

	if s.Enabled() {
		t.Error("Enabled() = true, want false")
	}

	if err := s.Close(); err != nil {
		t.Errorf("Close() error = %v, want nil", err)
	}
}

func TestCloseWithoutLoad(t *testing.T) {
	s := &Scheduler{enabled: true}

	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v, want nil", err)
	}

	if s.Enabled() {
		t.Error("Enabled() after Close() = true, want false")
	}

	if err := s.Close(); err != nil {
		t.Errorf("second Close() error = %v, want nil", err)
	}
}

func TestWatchReturnsWhenClosed(t *testing.T) {
	s := &Scheduler{closed: true}

	done := make(chan struct{})
	go func() {
		s.Watch(time.Millisecond)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Watch() did not return for a closed scheduler")
	}
}

func TestStatNames(t *testing.T) {
	want := map[string]bool{
		"hint_idle":    true,
		"hint_spill":   true,
		"hint_queued":  true,
		"hint_migrate": true,
		"direct":       true,
		"queued":       true,
		"steal":        true,
	}

	if len(statNames) != len(want) {
		t.Fatalf("statNames has %d entries, want %d", len(statNames), len(want))
	}

	seen := make(map[string]bool, len(statNames))
	for _, name := range statNames {
		if !want[name] {
			t.Errorf("unexpected stat name %q", name)
		}

		if seen[name] {
			t.Errorf("duplicate stat name %q", name)
		}
		seen[name] = true
	}
}
