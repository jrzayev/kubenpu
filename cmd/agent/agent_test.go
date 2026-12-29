package main

import (
	"errors"
	"slices"
	"testing"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/jrzayev/kubenpu/pkg/config"
)

func TestNewAgentRejectsInvalidConfig(t *testing.T) {
	tests := []struct {
		name   string
		mode   string
		config config.Config
		want   string
	}{
		{"LSM mode", modeK8s, config.Config{LSM: "on"}, `unknown LSM mode "on", want off, audit or enforce`},
		{
			"LSM in host mode", modeHost,
			config.Config{LSM: "audit", LSMAllowNamespaces: []string{"default"}},
			"LSM mode audit is not supported in host mode",
		},
		{
			"PCI ID", modeK8s,
			config.Config{LSM: "off", VfioPciIDs: []string{"tpu"}},
			`KUBENPU_VFIO_PCI_IDS: invalid PCI ID "tpu", want vendor:device like 8086:5917`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := newAgent(tt.config, tt.mode, false); err == nil || err.Error() != tt.want {
				t.Errorf("newAgent() error = %v, want %s", err, tt.want)
			}
		})
	}
}

func TestCloseRunsInReverseOrder(t *testing.T) {
	var closed []string

	a := &agent{}
	for _, name := range []string{"loader", "jobs", "nvidia"} {
		a.closers = append(a.closers, func() error {
			closed = append(closed, name)
			return errors.New(name)
		})
	}
	a.close()

	if want := []string{"nvidia", "jobs", "loader"}; !slices.Equal(closed, want) {
		t.Errorf("closed %v, want %v", closed, want)
	}
}

func TestReadEventsStopsWhenClosed(t *testing.T) {
	results := []error{nil, errors.New("invalid event"), nil, ringbuf.ErrClosed, nil}
	var handled []int

	next := -1
	readEvents(func() (int, error) {
		next++
		return next, results[next]
	}, newRateLimitedLogger(errorLogInterval), func(event int) {
		handled = append(handled, event)
	})

	if want := []int{0, 2}; !slices.Equal(handled, want) {
		t.Errorf("handled events %v, want %v", handled, want)
	}
}
