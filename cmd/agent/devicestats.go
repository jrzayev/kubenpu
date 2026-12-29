package main

import (
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/metrics"
)

const deviceStatsMaxAge = time.Second

type statsDevice struct {
	device discovery.Device
	vendor hw.Vendor
}

type deviceStatsReader struct {
	mu      sync.Mutex
	devices []statsDevice
	errors  *rateLimitedLogger
	readAt  time.Time
	cached  []metrics.DeviceStats
}

func newDeviceStatsReader() *deviceStatsReader {
	return &deviceStatsReader{errors: newRateLimitedLogger(errorLogInterval)}
}

func (r *deviceStatsReader) add(device statsDevice) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.devices = slices.DeleteFunc(r.devices, func(d statsDevice) bool {
		return d.device.PciAddress == device.device.PciAddress
	})
	r.devices = append(r.devices, device)
}

func (r *deviceStatsReader) Read() []metrics.DeviceStats {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.readAt.IsZero() && time.Since(r.readAt) < deviceStatsMaxAge {
		return r.cached
	}

	result := make([]metrics.DeviceStats, 0, len(r.devices))
	for _, d := range r.devices {
		stats, err := d.vendor.DeviceStats(d.device)
		if errors.Is(err, hw.ErrNotSupported) {
			continue
		}
		if err != nil {
			r.errors.Print(err)
			continue
		}

		result = append(result, metrics.DeviceStats{
			Device:          d.device.PciAddress,
			Vendor:          d.vendor.Name(),
			Busy:            durationFromNs(stats.BusyNs),
			MemoryUsedBytes: stats.MemoryUsedBytes,
			HasBusy:         stats.HasBusy,
			HasMemoryUsed:   stats.HasMemoryUsed,
		})
	}

	r.cached = result
	r.readAt = time.Now()

	return result
}
