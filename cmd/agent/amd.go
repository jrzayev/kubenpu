package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/kfd"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

const (
	amdgpuVendor = "amdgpu"

	maxAmdSources = 2
)

type eventCounters interface {
	DroppedEvents() (uint64, error)
	SkippedEvents() (uint64, error)
}

type amdDevices struct {
	driverNodes
	paths  discovery.Paths
	errors *rateLimitedLogger
	state  []string
	gpus   []discovery.Device
}

type amdMonitor struct {
	devices     *amdDevices
	reader      *amdReader
	collector   *metrics.Collector
	deviceStats *deviceStatsReader
	modulePath  string
	callers     *loader.Callers
	debug       bool
	errors      *rateLimitedLogger

	known   map[deviceNode]deviceMeta
	loader  *loader.Loader
	failed  bool
	active  bool
	sources chan func() (loader.Event, error)
	stop    context.CancelFunc
	done    chan struct{}

	mu         sync.Mutex
	tracer     *kfd.Tracer
	lateLoader *loader.Loader
	counters   []eventCounters
}

func newAmdDevices(paths discovery.Paths) *amdDevices {
	d := &amdDevices{paths: paths, errors: newRateLimitedLogger(errorLogInterval)}
	d.refreshIfChanged()

	return d
}

func (d *amdDevices) readState() []string {
	var state []string

	for _, path := range []string{d.paths.SysfsDriPath, filepath.Join(d.paths.SysfsKfdPath, "topology", "nodes")} {
		entries, err := os.ReadDir(path)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			state = append(state, entry.Name())
		}
	}

	if node, err := discovery.KfdNode(d.paths.SysfsKfdPath); err == nil {
		state = append(state, fmt.Sprintf("%d:%d", node.Major, node.Minor))
	}

	return state
}

func (d *amdDevices) refreshIfChanged() {
	state := d.readState()
	if slices.Equal(state, d.state) && len(d.unprotected) == 0 {
		return
	}

	if d.refresh() {
		d.state = state
	}
}

func (d *amdDevices) refresh() bool {
	gpus, partitions, err := discovery.DiscoverAmdgpu(d.paths.SysfsDriPath)
	if err != nil {
		d.errors.Print(fmt.Errorf("kfd: %w", err))
		return false
	}
	d.gpus = gpus

	nodes := d.withMajor(discovery.DrmMajor)
	add := func(device discovery.Device, name string) {
		for _, node := range device.Nodes {
			nodes[deviceNode{major: node.Major, minor: node.Minor}] = deviceMeta{pciAddress: name, vendor: amdgpuVendor}
		}
	}

	for _, gpu := range gpus {
		add(gpu, gpu.PciAddress)
	}
	if len(partitions) > 0 {
		topology, _ := kfd.ReadGPUs(d.paths.SysfsKfdPath, d.addresses())
		for _, partition := range partitions {
			add(partition, partitionName(topology, partition))
		}
	}
	if node, kerr := discovery.KfdNode(d.paths.SysfsKfdPath); kerr == nil {
		add(discovery.Device{Nodes: []discovery.Node{node}}, discovery.Kfd)
	}

	if err = d.replace(nodes); err != nil {
		d.errors.Print(fmt.Errorf("kfd: %w", err))
	}

	return true
}

func partitionName(topology kfd.GPUs, partition discovery.Device) string {
	for _, node := range partition.Nodes {
		if address := topology.RendererAddress(node.Minor); address != "" {
			return address
		}
	}

	return partition.PciAddress
}

func (d *amdDevices) addresses() []string {
	addresses := make([]string, 0, len(d.gpus))
	for _, gpu := range d.gpus {
		addresses = append(addresses, gpu.PciAddress)
	}

	return addresses
}

func (d *amdDevices) snapshot(debug bool) ([]openfiles.Holder, error) {
	node, err := discovery.KfdNode(d.paths.SysfsKfdPath)
	if err != nil {
		return nil, err
	}

	return openfiles.Snapshot([]openfiles.Device{{Major: node.Major, Minor: node.Minor}}, debug)
}

func (a *agent) startAmd() *amdMonitor {
	ctx, stop := context.WithCancel(context.Background())
	m := &amdMonitor{
		devices:     a.amdNodes,
		reader:      newAmdReader(a.collector, a.containerInfo),
		collector:   a.collector,
		deviceStats: a.deviceStats,
		modulePath:  a.config.SysfsModulePath,
		callers:     a.callers,
		debug:       a.debug,
		errors:      newRateLimitedLogger(errorLogInterval),
		known:       maps.Clone(a.nodes),
		loader:      a.loader,
		sources:     make(chan func() (loader.Event, error), maxAmdSources),
		stop:        stop,
		done:        make(chan struct{}),
	}

	m.update(time.Now())
	if m.tracer == nil && !m.failed {
		log.Print("kfd: driver is not loaded, waiting for it")
	}
	m.active = m.loader != nil || !m.failed && (m.tracer == nil || m.tracer.Traced())

	go func() {
		defer close(m.done)
		defer close(m.sources)
		runMonitor(ctx, a.config.Interval, m.update, m.read)
	}()

	return m
}

func (m *amdMonitor) usable() bool {
	return m != nil && m.active
}

func (m *amdMonitor) update(now time.Time) {
	m.devices.refreshIfChanged()

	if err := m.traceNewGPUs(); err != nil {
		log.Printf("amdgpu: DRM calls are not traced: %v", err)
	}

	if m.tracer == nil && !m.startTracer() {
		return
	}
	if err := m.tracer.Update(now); err != nil {
		m.errors.Print(fmt.Errorf("kfd: %w", err))
	}
}

func (m *amdMonitor) startTracer() bool {
	if m.failed || !kfd.DriverLoaded(m.devices.paths.SysfsKfdPath) {
		return false
	}

	tracer, err := kfd.New(kfd.Options{
		Path:       m.devices.paths.SysfsKfdPath,
		ModulePath: m.modulePath,
		Debug:      m.debug,
		Callers:    m.callers,
		Changed:    func() { m.devices.refresh() },
		Snapshot:   func() ([]openfiles.Holder, error) { return m.devices.snapshot(m.debug) },
	})
	if err != nil {
		m.failed = true
		log.Printf("kfd: hooks not attached, /dev/kfd is not traced: %v", err)
		return false
	}

	m.mu.Lock()
	m.tracer = tracer
	m.counters = append(m.counters, tracer)
	m.mu.Unlock()
	m.sources <- tracer.ReadEvent

	return true
}

func (m *amdMonitor) newGPUs() []discovery.Device {
	var gpus []discovery.Device

	for _, gpu := range m.devices.gpus {
		gpu.Nodes = slices.DeleteFunc(slices.Clone(gpu.Nodes), func(node discovery.Node) bool {
			_, ok := m.known[deviceNode{major: node.Major, minor: node.Minor}]
			return ok
		})
		if len(gpu.Nodes) == 0 {
			continue
		}

		for _, node := range gpu.Nodes {
			m.known[deviceNode{major: node.Major, minor: node.Minor}] = deviceMeta{pciAddress: gpu.PciAddress}
		}
		gpus = append(gpus, gpu)
	}

	return gpus
}

func (m *amdMonitor) traceNewGPUs() error {
	gpus := m.newGPUs()
	if len(gpus) == 0 {
		return nil
	}

	for _, gpu := range gpus {
		m.collector.SetDeviceInfo(gpu.PciAddress, amdgpuVendor, gpu.DriverName, gpu.PciID, gpu.NumaNode)
		m.deviceStats.add(statsDevice{device: gpu, vendor: hw.GetVendor(gpu)})
	}

	if m.loader == nil {
		if err := m.startLoader(); err != nil {
			return err
		}
	}

	for _, gpu := range gpus {
		if err := traceDevice(m.loader, gpu, hw.GetVendor(gpu)); err != nil {
			return err
		}
	}

	return nil
}

func (m *amdMonitor) startLoader() error {
	l, err := loader.NewLoader(m.callers, m.debug)
	if err != nil {
		return err
	}

	if err = l.CreateReader(); err == nil {
		err = l.Attach()
	}
	if err != nil {
		return errors.Join(err, l.Close())
	}

	m.loader = l
	m.mu.Lock()
	m.lateLoader = l
	m.counters = append(m.counters, l)
	m.mu.Unlock()
	m.sources <- l.ReadEvent

	return nil
}

func (m *amdMonitor) read() {
	path := m.devices.paths.SysfsKfdPath
	if !kfd.DriverLoaded(path) {
		m.reader.report(nil, kfd.GPUs{})
		return
	}

	var processes []kfd.Process
	var err error
	if m.tracer != nil {
		if processes, err = m.tracer.Processes(); err != nil {
			m.errors.Print(fmt.Errorf("kfd: %w", err))
		}
	}

	gpus, err := kfd.ReadGPUs(path, m.devices.addresses())
	m.reader.logTopology(err)
	m.reader.report(processes, gpus)
}

func (m *amdMonitor) sum(count func(source eventCounters) (uint64, error)) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var total uint64
	for _, source := range m.counters {
		value, err := count(source)
		if err != nil {
			return 0, err
		}
		total += value
	}

	return total, nil
}

func (m *amdMonitor) DroppedEvents() (uint64, error) {
	return m.sum(eventCounters.DroppedEvents)
}

func (m *amdMonitor) SkippedEvents() (uint64, error) {
	return m.sum(eventCounters.SkippedEvents)
}

func (m *amdMonitor) UnreadableCalls() (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.tracer == nil {
		return 0, nil
	}

	return m.tracer.UnreadableCalls()
}

func (m *amdMonitor) CloseReaders() error {
	m.stop()
	<-m.done

	var errs []error
	if m.tracer != nil {
		errs = append(errs, m.tracer.CloseReader())
	}
	if m.lateLoader != nil {
		errs = append(errs, m.lateLoader.CloseReader())
	}

	return errors.Join(errs...)
}

func (m *amdMonitor) Close() error {
	errs := []error{m.CloseReaders()}
	if m.tracer != nil {
		errs = append(errs, m.tracer.Close())
	}
	if m.lateLoader != nil {
		errs = append(errs, m.lateLoader.Close())
	}

	return errors.Join(errs...)
}
