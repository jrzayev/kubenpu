package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"path"
	"slices"
	"sync"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/nvidia"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"github.com/jrzayev/kubenpu/pkg/podmap"
)

const nvidiaVendor = "nvidia"

type nvidiaSource interface {
	Memory() (nvidia.Memory, error)
}

type accessDevices interface {
	AddDevice(major, minor uint32) error
	DeleteDevice(major, minor uint32) error
}

type nvidiaDevices struct {
	paths     discovery.Paths
	collector *metrics.Collector
	access    accessDevices
	errors    *rateLimitedLogger
	gpus      []string

	mu    sync.RWMutex
	nodes map[deviceNode]deviceMeta
}

type nvidiaReader struct {
	source        nvidiaSource
	collector     *metrics.Collector
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	errors        *rateLimitedLogger
	logged        map[unknownMemory]struct{}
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

func (d *nvidiaDevices) get(node deviceNode) (deviceMeta, bool) {
	if d == nil {
		return deviceMeta{}, false
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	device, ok := d.nodes[node]
	return device, ok
}

func (d *nvidiaDevices) withNodes(devices map[deviceNode]deviceMeta) map[deviceNode]deviceMeta {
	if d == nil {
		return devices
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	merged := maps.Clone(devices)
	maps.Copy(merged, d.nodes)

	return merged
}

func (d *nvidiaDevices) set(devices []discovery.Device) {
	shared, err := discovery.NvidiaSharedNodes(d.paths.ProcDevicesPath)
	if err != nil {
		d.errors.Print(fmt.Errorf("nvidia: %w", err))
	}

	d.mu.RLock()
	old := d.nodes
	d.mu.RUnlock()

	nodes := make(map[deviceNode]deviceMeta)
	for node, device := range old {
		if node.major == discovery.NvidiaMajor {
			nodes[node] = device
		}
	}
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

	d.mu.Lock()
	d.nodes = nodes
	d.mu.Unlock()

	if err = d.updateAccess(old, nodes); err != nil {
		d.errors.Print(err)
	}
}

func (d *nvidiaDevices) updateAccess(old, nodes map[deviceNode]deviceMeta) error {
	if d.access == nil {
		return nil
	}

	var errs []error
	for node := range nodes {
		if _, ok := old[node]; !ok {
			errs = append(errs, d.access.AddDevice(node.major, node.minor))
		}
	}
	for node := range old {
		if _, ok := nodes[node]; !ok {
			errs = append(errs, d.access.DeleteDevice(node.major, node.minor))
		}
	}

	return errors.Join(errs...)
}

func (d *nvidiaDevices) refresh() {
	devices, err := discovery.DiscoverNvidia(d.paths)
	if err != nil {
		d.errors.Print(fmt.Errorf("nvidia: %w", err))
		return
	}

	d.set(devices)
}

func (d *nvidiaDevices) refreshIfChanged() {
	gpus, err := discovery.NvidiaGPUNames(d.paths.ProcNvidiaPath)
	if err != nil {
		d.errors.Print(fmt.Errorf("nvidia: %w", err))
		return
	}

	if slices.Equal(gpus, d.gpus) {
		return
	}
	d.gpus = gpus

	if len(gpus) > 0 {
		d.refresh()
	}
}

func (d *nvidiaDevices) snapshot(debug bool) ([]openfiles.Holder, error) {
	d.mu.RLock()
	nodes := make([]openfiles.Device, 0, len(d.nodes))
	for node, device := range d.nodes {
		if device.pciAddress != discovery.NvidiaUvm {
			nodes = append(nodes, openfiles.Device{Major: node.major, Minor: node.minor})
		}
	}
	d.mu.RUnlock()

	return snapshotHolders(nodes, debug)
}

func startNvidia(devices *nvidiaDevices, modulePath string, collector *metrics.Collector,
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error),
	interval time.Duration, debug bool) (*nvidiaMonitor, error) {
	tracer, err := nvidia.New(nvidia.Options{
		ModulePath: modulePath,
		Debug:      debug,
		Changed:    devices.refresh,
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
		m.run(ctx, interval)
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

func (m *nvidiaMonitor) run(ctx context.Context, interval time.Duration) {
	updates := time.NewTicker(nvidia.PollInterval)
	defer updates.Stop()

	reads := time.NewTicker(interval)
	defer reads.Stop()

	m.read()

	for {
		select {
		case <-ctx.Done():
			return
		case <-updates.C:
			m.update(time.Now())
		case <-reads.C:
			m.read()
		}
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
		logged:        make(map[unknownMemory]struct{}),
	}
}

func (r *nvidiaReader) Read() error {
	memory, err := r.source.Memory()
	if errors.Is(err, nvidia.ErrMemoryNotTracked) {
		err = nil
	}

	containers := r.resolve(memory.Processes)
	r.logUnknown(memory.Processes, containers)
	r.collector.SetGPUMemory(sumGPUMemory(memory, containers))

	return err
}

func (r *nvidiaReader) resolve(processes map[nvidia.Process]nvidia.Unknown) map[nvidia.Process]metrics.Container {
	containers := make(map[nvidia.Process]metrics.Container, len(processes))

	for process := range processes {
		info, err := r.containerInfo(process.CgroupID, process.TGID)
		if err != nil {
			if dropReason(err) == metrics.ReasonLookupError {
				r.errors.Print(err)
			}
			continue
		}
		containers[process] = metricsContainer(info)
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
		if _, ok := r.logged[entry]; ok {
			continue
		}

		r.logged[entry] = struct{}{}
		log.Printf("nvidia: GPU memory of process %d in %s is unknown: %s", process.TGID,
			path.Join(container.Namespace, container.Pod, container.Name), reason)
	}

	for entry := range r.logged {
		if _, ok := processes[entry.process]; !ok && entry.process != (nvidia.Process{}) {
			delete(r.logged, entry)
		}
	}
}

func sumGPUMemory(memory nvidia.Memory, containers map[nvidia.Process]metrics.Container) map[metrics.GPUMemoryTarget]uint64 {
	allocations := make(map[metrics.Container]map[nvidia.AllocationID]uint64)
	for _, container := range containers {
		allocations[container] = make(map[nvidia.AllocationID]uint64)
	}

	for _, allocation := range memory.Allocations {
		if container, ok := containers[allocation.Process]; ok {
			allocations[container][allocation.ID] = allocation.Bytes
		}
	}

	for process, container := range containers {
		if memory.Processes[process] != nvidia.Known {
			delete(allocations, container)
		}
	}

	allocated := make(map[metrics.GPUMemoryTarget]uint64, len(allocations))
	for container, sizes := range allocations {
		var total uint64
		for _, size := range sizes {
			total += size
		}
		allocated[metrics.GPUMemoryTarget{Container: container, Vendor: nvidiaVendor}] = total
	}

	return allocated
}
