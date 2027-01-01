package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/jrzayev/kubenpu/pkg/config"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/metrics"
)

type fakeTracer struct {
	limit   int
	err     error
	minors  []uint32
	vendors []string
}

func (f *fakeTracer) AddDevice(_, minor, _ uint32) error {
	if len(f.minors) == f.limit {
		return fmt.Errorf("failed to add device: %w", f.err)
	}

	f.minors = append(f.minors, minor)
	return nil
}

func (f *fakeTracer) AddVendorIoctls(_ uint32, vendor hw.Vendor) error {
	f.vendors = append(f.vendors, vendor.Name())
	return nil
}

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

func TestKeepCallers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create eBPF maps")
	}

	tests := []struct {
		name       string
		mode       string
		cgroupRoot string
		kept       bool
	}{
		{"host", modeHost, t.TempDir(), true},
		{"host without a cgroup root", modeHost, "/missing", true},
		{"kubernetes", modeK8s, t.TempDir(), true},
		{"kubernetes without a cgroup root", modeK8s, "/missing", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &agent{
				mode:    tt.mode,
				config:  config.Config{CgroupRootPath: tt.cgroupRoot},
				devices: []discovery.Device{{DriverName: "nvidia"}},
			}
			defer a.close()

			if err := a.loadPrograms(); err != nil || (a.callers != nil) != tt.kept {
				t.Errorf("loadPrograms() error = %v, callers %v, want a map: %v", err, a.callers, tt.kept)
			}
		})
	}
}

func TestReadEventsStopsWhenClosed(t *testing.T) {
	results := []error{nil, errors.New("invalid event"), nil, ringbuf.ErrClosed, nil}
	var handled []int

	next := -1
	readEvents(nil, func() (int, error) {
		next++
		return next, results[next]
	}, newRateLimitedLogger(errorLogInterval), func(event int) {
		handled = append(handled, event)
	})

	if want := []int{0, 2}; !slices.Equal(handled, want) {
		t.Errorf("handled events %v, want %v", handled, want)
	}
}

func TestReadEventsWaitsAfterError(t *testing.T) {
	const failures = 10

	tests := []struct {
		name      string
		stopAfter time.Duration
		reads     int
		waited    time.Duration
	}{
		{"reader fails until it is closed", time.Hour, failures + 1, failures * readRetryDelay},
		{"agent stops during the wait", readRetryDelay / 4, 1, readRetryDelay / 4},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stopped := make(chan struct{})
				stop := time.AfterFunc(tt.stopAfter, func() { close(stopped) })
				defer stop.Stop()

				start, reads := time.Now(), 0
				readEvents(stopped, func() (int, error) {
					reads++
					if reads > failures {
						return 0, ringbuf.ErrClosed
					}
					return 0, errors.New("epoll wait failed")
				}, newRateLimitedLogger(errorLogInterval), func(int) {})

				if waited := time.Since(start); reads != tt.reads || waited != tt.waited {
					t.Errorf("%d reads in %s, want %d in %s", reads, waited, tt.reads, tt.waited)
				}
			})
		})
	}
}

func TestProcessEventsWaitsForQueue(t *testing.T) {
	const calls = 10000

	read := 0
	sources := make(chan func() (loader.Event, error), 1)
	sources <- func() (loader.Event, error) {
		if read == calls {
			return loader.Event{}, ringbuf.ErrClosed
		}
		read++
		return loader.Event{}, nil
	}
	close(sources)

	a := &agent{
		config:    config.Config{QueueSize: 1},
		collector: metrics.NewCollector(),
		amd:       &amdMonitor{sources: sources},
	}
	stopped := make(chan struct{})
	close(stopped)
	a.processEvents(stopped)

	const name = "kubenpu_events_dropped_total{reason=" + metrics.ReasonDeviceUnknown + "}"
	if got := gatherValues(t, a.collector)[name]; got != calls {
		t.Errorf("%v events handled, want %d", got, calls)
	}
}

func TestTraceDeviceOverLimit(t *testing.T) {
	devices := []discovery.Device{
		{DriverName: "amdgpu", Nodes: []discovery.Node{{Major: 226, Minor: 1}, {Major: 226, Minor: 128}}},
		{DriverName: "amdgpu", Nodes: []discovery.Node{{Major: 226, Minor: 2}, {Major: 226, Minor: 129}}},
	}

	tests := []struct {
		name    string
		err     error
		fails   bool
		vendors int
	}{
		{"map is full", loader.ErrDeviceLimit, false, 2},
		{"map is broken", errors.New("bad file descriptor"), true, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tracer := &fakeTracer{limit: 3, err: tt.err}

			var errs []error
			for _, device := range devices {
				errs = append(errs, traceDevice(tracer, device, hw.GetVendor(device)))
			}

			if err := errors.Join(errs...); (err != nil) != tt.fails {
				t.Errorf("traceDevice() error = %v, want an error %v", err, tt.fails)
			}
			if want := []uint32{1, 128, 2}; !slices.Equal(tracer.minors, want) || len(tracer.vendors) != tt.vendors {
				t.Errorf("traced %v, calls of %v, want %v, %d vendors", tracer.minors, tracer.vendors, want, tt.vendors)
			}
		})
	}
}
