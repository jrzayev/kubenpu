package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"slices"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/nvidia"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"github.com/jrzayev/kubenpu/pkg/podmap"
)

const nvidiaVendor = "nvidia"

type nvidiaSource interface {
	Memory() (nvidia.Memory, error)
}

type nvidiaDevices struct {
	driverNodes
	paths     discovery.Paths
	collector *metrics.Collector
	errors    *rateLimitedLogger
	state     []string
}

type nvidiaReader struct {
	source        nvidiaSource
	collector     *metrics.Collector
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	errors        *rateLimitedLogger
	logged        map[unknownMemory]nvidia.Process
}

type unknownMemory struct {
	container metrics.Container
	process   nvidia.Process
}

type nvidiaMonitor struct {
	tracer  *nvidia.Tracer
	devices *nvidiaDevices
	reader  *nvidiaReader
	errors  *rateLimitedLogger
	waiting bool
	stop    context.CancelFunc
	done    chan struct{}
}

func newNvidiaDevices(paths discovery.Paths, collector *metrics.Collector, devices []discovery.Device) *nvidiaDevices {
	d := &nvidiaDevices{paths: paths, collector: collector, errors: newRateLimitedLogger(errorLogInterval)}
	d.set(devices)

	return d
}

func (d *nvidiaDevices) set(devices []discovery.Device) {
	shared, err := discovery.NvidiaSharedNodes(d.paths.ProcDevicesPath)
	if err != nil {
		d.errors.Print(fmt.Errorf("nvidia: %w", err))
	}

	nodes := d.withMajor(discovery.NvidiaMajor)
	for name, node := range shared {
		nodes[deviceNode{major: node.Major, minor: node.Minor}] = deviceMeta{pciAddress: name, vendor: nvidiaVendor}
	}

	for _, device := range devices {
		if !device.IsNvidia() {
			continue
		}

		for _, node := range device.Nodes {
			nodes[deviceNode{major: node.Major, minor: node.Minor}] = deviceMeta{
				pciAddress: device.PciAddress,
				vendor:     nvidiaVendor,
			}
		}
		d.collector.SetDeviceInfo(device.PciAddress, nvidiaVendor, device.DriverName, device.PciID, device.NumaNode)
	}

	if err = d.replace(nodes); err != nil {
		d.errors.Print(err)
	}
}

func (d *nvidiaDevices) refresh() bool {
	devices, err := discovery.DiscoverNvidia(d.paths)
	if err != nil {
		d.errors.Print(fmt.Errorf("nvidia: %w", err))
		return false
	}

	d.set(devices)
	return true
}

func (d *nvidiaDevices) readState() ([]string, error) {
	state, err := discovery.NvidiaGPUNames(d.paths.ProcNvidiaPath)
	if err != nil || len(state) == 0 {
		return nil, err
	}

	if entries, derr := os.ReadDir(d.paths.DriPath); derr == nil {
		for _, entry := range entries {
			state = append(state, entry.Name())
		}
	}

	return state, nil
}

func (d *nvidiaDevices) refreshIfChanged() {
	state, err := d.readState()
	if err != nil {
		d.errors.Print(fmt.Errorf("nvidia: %w", err))
		return
	}

	protected := len(d.unprotected) == 0
	if slices.Equal(state, d.state) && protected {
		return
	}

	if len(state) == 0 && protected || d.refresh() {
		d.state = state
	}
}

func (d *nvidiaDevices) snapshot(debug bool) ([]openfiles.Holder, error) {
	var nodes []openfiles.Device
	for node, device := range d.all() {
		if device.pciAddress != discovery.NvidiaUvm {
			nodes = append(nodes, openfiles.Device{Major: node.major, Minor: node.minor})
		}
	}

	return openfiles.Snapshot(nodes, debug)
}

func startNvidia(devices *nvidiaDevices, modulePath string, callers *loader.Callers, collector *metrics.Collector,
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error),
	interval time.Duration, debug bool) (*nvidiaMonitor, error) {
	tracer, err := nvidia.New(nvidia.Options{
		ModulePath: modulePath,
		Debug:      debug,
		Callers:    callers,
		Changed:    func() { devices.refresh() },
		Snapshot:   func() ([]openfiles.Holder, error) { return devices.snapshot(debug) },
	})
	if err != nil {
		return nil, err
	}

	ctx, stop := context.WithCancel(context.Background())
	m := &nvidiaMonitor{
		tracer:  tracer,
		devices: devices,
		reader:  newNvidiaReader(tracer, collector, containerInfo),
		errors:  newRateLimitedLogger(errorLogInterval),
		waiting: !nvidia.DriverLoaded(modulePath),
		stop:    stop,
		done:    make(chan struct{}),
	}

	if m.waiting {
		log.Print("nvidia: driver is not loaded, waiting for it")
	}
	m.update(time.Now())

	go func() {
		defer close(m.done)
		runMonitor(ctx, interval, m.update, m.read)
	}()

	return m, nil
}

func (m *nvidiaMonitor) usable() bool {
	return m != nil && (m.waiting || m.tracer.Traced())
}

func (m *nvidiaMonitor) update(now time.Time) {
	if err := m.tracer.Update(now); err != nil {
		m.errors.Print(fmt.Errorf("nvidia: %w", err))
	}
	m.devices.refreshIfChanged()
}

func (m *nvidiaMonitor) read() {
	if err := m.reader.Read(); err != nil {
		m.errors.Print(fmt.Errorf("nvidia: %w", err))
	}
}

func (m *nvidiaMonitor) Close() error {
	m.stop()
	<-m.done

	return m.tracer.Close()
}

func newNvidiaReader(source nvidiaSource, collector *metrics.Collector,
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)) *nvidiaReader {
	return &nvidiaReader{
		source:        source,
		collector:     collector,
		containerInfo: containerInfo,
		errors:        newRateLimitedLogger(errorLogInterval),
		logged:        make(map[unknownMemory]nvidia.Process),
	}
}

func (r *nvidiaReader) Read() error {
	memory, err := r.source.Memory()
	if errors.Is(err, nvidia.ErrMemoryNotTracked) {
		err = nil
	}

	containers := r.resolve(memory.Processes)
	r.logUnknown(memory.Processes, containers)
	r.collector.SetGPUMemory(nvidiaVendor, sumGPUMemory(memory, containers))

	return err
}

func (r *nvidiaReader) resolve(processes map[nvidia.Process]nvidia.Unknown) map[nvidia.Process]metrics.Container {
	containers := make(map[nvidia.Process]metrics.Container, len(processes))

	for process := range processes {
		if container, ok := findContainer(r.containerInfo, process.CgroupID, process.TGID, r.errors); ok {
			containers[process] = container
		}
	}

	return containers
}

func (r *nvidiaReader) logUnknown(processes map[nvidia.Process]nvidia.Unknown,
	containers map[nvidia.Process]metrics.Container) {
	for process, container := range containers {
		reason := processes[process]
		if reason == nvidia.Known {
			continue
		}

		entry := unknownMemory{container: container, process: process}
		if reason == nvidia.UnknownStartedBefore {
			entry.process = nvidia.Process{}
		}
		_, logged := r.logged[entry]
		r.logged[entry] = process
		if logged {
			continue
		}

		log.Printf("nvidia: GPU memory of process %d in %s is unknown: %s", process.TGID,
			path.Join(container.Namespace, container.Pod, container.Name), reason)
	}

	for entry, process := range r.logged {
		if _, ok := processes[process]; !ok && (entry.process == process || !r.containerExists(process)) {
			delete(r.logged, entry)
		}
	}
}

func (r *nvidiaReader) containerExists(process nvidia.Process) bool {
	_, err := r.containerInfo(process.CgroupID, process.TGID)

	return err == nil || dropReason(err) == metrics.ReasonLookupError
}

func sumGPUMemory(memory nvidia.Memory, containers map[nvidia.Process]metrics.Container) map[metrics.Target]uint64 {
	sizes := nvidia.Allocated(memory, func(process nvidia.Process) (metrics.Container, bool) {
		container, ok := containers[process]
		return container, ok
	})

	allocated := make(map[metrics.Target]uint64, len(sizes))
	for container, size := range sizes {
		allocated[metrics.Target{Container: container, Vendor: nvidiaVendor}] = size
	}

	return allocated
}
