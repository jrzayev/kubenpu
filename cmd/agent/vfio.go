package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"github.com/jrzayev/kubenpu/pkg/podmap"
	"github.com/jrzayev/kubenpu/pkg/vfio"
)

const vfioRetention = time.Minute

type vfioSource interface {
	OpenFiles() ([]vfio.OpenFile, error)
	Mappings() ([]vfio.Mapping, error)
	Interrupts() ([]vfio.Interrupts, error)
	DeleteInterrupts(interrupts vfio.Interrupts) (bool, error)
}

type vfioProcess struct {
	container metrics.Container
	resolved  bool
	skipped   bool
	err       error
	readAt    time.Time
}

type vfioCount struct {
	last      uint64
	reported  uint64
	changedAt time.Time
	readAt    time.Time
}

type vfioReader struct {
	source        vfioSource
	devices       map[deviceNode]deviceMeta
	vendors       map[string]string
	vendorNames   map[uint32]string
	collector     *metrics.Collector
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	errors        *rateLimitedLogger

	processes map[vfio.Process]*vfioProcess
	counts    map[vfio.InterruptID]*vfioCount
}

type vfioMonitor struct {
	tracer *vfio.Tracer
	stop   context.CancelFunc
	done   chan struct{}
}

func newVfioReader(source vfioSource, vfioDevices []statsDevice, devices map[deviceNode]deviceMeta,
	collector *metrics.Collector,
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)) *vfioReader {
	r := &vfioReader{
		source:        source,
		devices:       devices,
		vendors:       make(map[string]string, len(vfioDevices)),
		vendorNames:   make(map[uint32]string),
		collector:     collector,
		containerInfo: containerInfo,
		errors:        newRateLimitedLogger(errorLogInterval),
		processes:     make(map[vfio.Process]*vfioProcess),
		counts:        make(map[vfio.InterruptID]*vfioCount),
	}

	for _, d := range vfioDevices {
		name := d.vendor.Name()
		r.vendors[d.device.PciAddress] = name
		r.vendorNames[hw.GetVendorID(name)] = name
	}

	return r
}

func startVfio(vfioDevices []statsDevice, devices map[deviceNode]deviceMeta, collector *metrics.Collector,
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error),
	interval time.Duration, debug bool) (*vfioMonitor, error) {
	tracer, err := vfio.New(debug)
	if err != nil {
		return nil, err
	}

	for _, d := range vfioDevices {
		if err = tracer.AddDevice(d.device, hw.GetVendorID(d.vendor.Name())); err != nil {
			return nil, errors.Join(err, tracer.Close())
		}
	}

	if err = tracer.Attach(); err != nil {
		return nil, errors.Join(err, tracer.Close())
	}

	err = tracer.Seed(func(groups []openfiles.Device) ([]openfiles.Holder, error) {
		return openfiles.Snapshot(groups, debug)
	})
	if err != nil {
		log.Printf("vfio: devices open at start not available: %v", err)
	}

	files, err := tracer.OpenFiles()
	if err != nil {
		log.Printf("vfio: %v", err)
	}
	for tgid, addresses := range seededDevices(files, devices) {
		log.Printf("vfio: process %d opened %s before the agent started, its DMA size is unknown until it opens the device again",
			tgid, strings.Join(addresses, ", "))
	}

	ctx, stop := context.WithCancel(context.Background())
	m := &vfioMonitor{tracer: tracer, stop: stop, done: make(chan struct{})}
	reader := newVfioReader(tracer, vfioDevices, devices, collector, containerInfo)

	go func() {
		defer close(m.done)
		reader.Run(ctx, interval)
	}()

	return m, nil
}

func seededDevices(files []vfio.OpenFile, devices map[deviceNode]deviceMeta) map[uint32][]string {
	seeded := make(map[uint32][]string)

	for _, file := range files {
		device, ok := devices[deviceNode{major: file.Major, minor: file.Minor}]
		if !ok || !file.Seeded {
			continue
		}
		seeded[file.Process.TGID] = append(seeded[file.Process.TGID], device.pciAddress)
	}

	return seeded
}

func (m *vfioMonitor) Close() error {
	m.stop()
	<-m.done

	return m.tracer.Close()
}

func (r *vfioReader) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		if err := r.Read(time.Now()); err != nil {
			r.errors.Print(err)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *vfioReader) Read(now time.Time) error {
	files, err := r.source.OpenFiles()
	if err != nil {
		return err
	}

	mappings, err := r.source.Mappings()
	if err != nil {
		return err
	}

	interrupts, err := r.source.Interrupts()
	if err != nil {
		return err
	}

	r.readOpenFiles(files, now)
	r.readMappings(mappings, files, now)
	err = r.readInterrupts(interrupts, now)
	r.forget(now)

	return err
}

func (r *vfioReader) readOpenFiles(files []vfio.OpenFile, now time.Time) {
	open := make(map[metrics.Target]uint64)

	for _, file := range files {
		device, ok := r.devices[deviceNode{major: file.Major, minor: file.Minor}]
		if !ok {
			continue
		}

		process := r.process(file.Process, now)
		if !process.resolved {
			continue
		}

		open[metrics.Target{
			Container: process.container,
			Device:    device.pciAddress,
			Vendor:    device.vendor,
		}]++
	}

	r.collector.SetOpenDevices(open)
}

func (r *vfioReader) readMappings(mappings []vfio.Mapping, files []vfio.OpenFile, now time.Time) {
	holders := make(map[uint32]bool, len(files))
	for _, file := range files {
		holders[file.Process.TGID] = holders[file.Process.TGID] || file.Seeded
	}

	mapped := make(map[metrics.DMATarget]uint64)

	for _, mapping := range mappings {
		seeded, ok := holders[mapping.Process.TGID]
		if !ok || seeded || mapping.Seeded {
			continue
		}

		process := r.process(mapping.Process, now)
		if !process.resolved {
			continue
		}

		mapped[metrics.DMATarget{
			Container: process.container,
			Vendor:    r.vendorNames[mapping.VendorID],
		}] += mapping.Bytes
	}

	r.collector.SetDMAMapped(mapped)
}

func (r *vfioReader) readInterrupts(interrupts []vfio.Interrupts, now time.Time) error {
	var errs []error

	for _, entry := range interrupts {
		count, ok := r.counts[entry.ID]
		if !ok {
			count = &vfioCount{changedAt: now}
			r.counts[entry.ID] = count
		}
		count.readAt = now

		if entry.Count > count.last {
			count.last = entry.Count
			count.changedAt = now
		}

		process := r.process(entry.Process, now)
		if process.resolved && count.last > count.reported {
			r.collector.RecordInterrupts(metrics.Target{
				Container: process.container,
				Device:    entry.PciAddress,
				Vendor:    r.vendors[entry.PciAddress],
			}, entry.Vector, count.last-count.reported)
			count.reported = count.last
		}

		if !entry.Final || now.Sub(count.changedAt) < vfioRetention {
			continue
		}

		deleted, err := r.source.DeleteInterrupts(entry)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		if lost := count.last - count.reported; deleted && lost > 0 && !process.skipped {
			r.collector.IncEventsDropped(dropReason(process.err))
			r.errors.Print(fmt.Errorf("vfio: %d interrupts of %s not reported: %w", lost, entry.PciAddress, process.err))
		}
	}

	return errors.Join(errs...)
}

func (r *vfioReader) process(key vfio.Process, now time.Time) *vfioProcess {
	process, ok := r.processes[key]
	if !ok {
		process = &vfioProcess{}
		r.processes[key] = process
	}

	if process.resolved || process.skipped || process.readAt.Equal(now) {
		process.readAt = now
		return process
	}
	process.readAt = now

	info, err := r.containerInfo(key.CgroupID, key.TGID)
	process.err = err
	if err == nil {
		process.container = metricsContainer(info)
		process.resolved = true
		return process
	}

	switch reason := dropReason(err); reason {
	case metrics.ReasonNotPod:
		process.skipped = true
		r.collector.IncEventsDropped(reason)
	case metrics.ReasonLookupError:
		r.errors.Print(err)
	}

	return process
}

func (r *vfioReader) forget(now time.Time) {
	counts := make(map[vfio.InterruptID]*vfioCount, len(r.counts))
	for id, count := range r.counts {
		if now.Sub(count.readAt) < vfioRetention {
			counts[id] = count
		}
	}
	r.counts = counts

	processes := make(map[vfio.Process]*vfioProcess, len(r.processes))
	for key, process := range r.processes {
		if process.readAt.Equal(now) {
			processes[key] = process
		}
	}
	r.processes = processes
}
