package main

import (
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/jrzayev/kubenpu/pkg/config"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/jobtrace"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/lsm"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/podmap"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

var jobTracers = map[string]func(minor uint32, debug bool) (*jobtrace.Tracer, error){
	"i915": jobtrace.NewI915,
	"ivpu": jobtrace.NewIvpu,
}

type deviceNode struct {
	major uint32
	minor uint32
}

type deviceMeta struct {
	pciAddress string
	vendor     string
}

type agent struct {
	config     config.Config
	mode       string
	debug      bool
	policy     lsm.Policy
	vfioPciIDs discovery.PciIDs
	registry   *prometheus.Registry
	collector  *metrics.Collector

	devices      []discovery.Device
	drmDevices   []discovery.Device
	vfioDevices  []statsDevice
	statsDevices []statsDevice
	nvidiaNodes  *nvidiaDevices
	nodes        map[deviceNode]deviceMeta
	jobMinors    map[string]uint32

	loader *loader.Loader
	jobs   []*jobtrace.Tracer
	access *accessControl
	nvidia *nvidiaMonitor

	containerInfo  func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	listContainers func() (map[podmap.ContainerInfo]struct{}, error)

	droppedSources []func() (uint64, error)
	skippedSources []func() (uint64, error)
	closers        []func() error
}

func newAgent(appConfig config.Config, mode string, debug bool) (*agent, error) {
	policy, err := lsm.NewPolicy(appConfig.LSM, appConfig.LSMAllowNamespaces, appConfig.LSMDenyNamespaces)
	if err != nil {
		return nil, err
	}

	if mode == modeHost && policy.Active() {
		return nil, fmt.Errorf("LSM mode %s is not supported in host mode", policy.Mode())
	}

	vfioPciIDs, err := discovery.ParsePciIDs(appConfig.VfioPciIDs)
	if err != nil {
		return nil, fmt.Errorf("KUBENPU_VFIO_PCI_IDS: %w", err)
	}

	a := &agent{
		config:     appConfig,
		mode:       mode,
		debug:      debug,
		policy:     policy,
		vfioPciIDs: vfioPciIDs,
		registry:   prometheus.NewRegistry(),
		collector:  metrics.NewCollector(),
		nodes:      make(map[deviceNode]deviceMeta),
		jobMinors:  make(map[string]uint32),
	}
	a.registry.MustRegister(a.collector)
	a.registry.MustRegister(collectors.NewGoCollector())
	a.registry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	return a, nil
}

func (a *agent) start() error {
	if err := a.discoverDevices(); err != nil {
		return err
	}

	if err := a.loadPrograms(); err != nil {
		return err
	}

	if err := a.registerDevices(); err != nil {
		return err
	}

	if err := a.attachPrograms(); err != nil {
		return err
	}

	a.traceJobs()

	if err := a.openContainerMap(); err != nil {
		return err
	}

	if err := a.controlAccess(); err != nil {
		return err
	}

	if err := a.traceNvidia(); err != nil {
		return err
	}

	if err := a.traceVfio(); err != nil {
		return err
	}

	a.setMetricSources()

	if a.config.SchedExt {
		a.loadScheduler()
	}

	return nil
}

func (a *agent) close() {
	for _, closer := range slices.Backward(a.closers) {
		if err := closer(); err != nil {
			log.Print(err)
		}
	}
}

func (a *agent) discoverDevices() error {
	paths := discovery.Paths{
		DriPath:         a.config.DriPath,
		AccelPath:       a.config.AccelPath,
		SysfsDriPath:    a.config.SysfsDriPath,
		SysfsAccelPath:  a.config.SysfsAccelPath,
		SysfsVfioPath:   a.config.SysfsVfioPath,
		SysfsIommuPath:  a.config.SysfsIommuPath,
		SysfsPciPath:    a.config.SysfsPciPath,
		ProcNvidiaPath:  a.config.ProcNvidiaPath,
		ProcDevicesPath: a.config.ProcDevicesPath,
	}

	devices, err := discovery.Discover(paths, a.vfioPciIDs)
	if err != nil {
		return err
	}

	a.devices = devices
	a.drmDevices = slices.DeleteFunc(slices.Clone(devices), func(d discovery.Device) bool {
		return d.IsVfio() || d.IsNvidia()
	})

	if discovery.HasNvidia(devices, paths) {
		a.nvidiaNodes = newNvidiaDevices(paths, a.collector, devices)
	}

	return nil
}

func (a *agent) loadPrograms() error {
	if len(a.drmDevices) == 0 && (len(a.devices) > 0 || a.nvidiaNodes != nil) {
		return loader.CheckKernel()
	}

	l, err := loader.NewLoader(a.debug)
	if err != nil {
		return err
	}

	a.loader = l
	a.closers = append(a.closers, l.Close)

	return nil
}

func (a *agent) registerDevices() error {
	for _, device := range a.devices {
		vendor := hw.GetVendor(device)
		if vendor == nil {
			log.Printf("Found unknown device: %v", device)
			continue
		}

		if device.IsNvidia() {
			continue
		}

		a.describeDevice(device, vendor)

		if device.IsVfio() {
			a.vfioDevices = append(a.vfioDevices, statsDevice{device: device, vendor: vendor})
			continue
		}

		if err := a.traceDevice(device, vendor); err != nil {
			return err
		}
	}

	return nil
}

func (a *agent) describeDevice(device discovery.Device, vendor hw.Vendor) {
	a.statsDevices = append(a.statsDevices, statsDevice{device: device, vendor: vendor})
	if _, ok := jobTracers[vendor.Name()]; ok {
		a.jobMinors[vendor.Name()] = device.Nodes[0].Minor
	}

	a.collector.SetDeviceInfo(
		device.PciAddress,
		vendor.Name(),
		device.DriverName,
		device.PciID,
		device.NumaNode,
	)

	for _, node := range device.Nodes {
		a.nodes[deviceNode{major: node.Major, minor: node.Minor}] = deviceMeta{
			pciAddress: device.PciAddress,
			vendor:     vendor.Name(),
		}
	}
}

func (a *agent) traceDevice(device discovery.Device, vendor hw.Vendor) error {
	vendorID := hw.GetVendorID(vendor.Name())

	for _, node := range device.Nodes {
		if err := a.loader.AddDevice(node.Major, node.Minor, vendorID); err != nil {
			return err
		}
	}

	return a.loader.AddVendorIoctls(vendorID, vendor)
}

func (a *agent) attachPrograms() error {
	if a.loader == nil {
		return nil
	}

	if err := a.loader.Attach(); err != nil {
		return err
	}

	a.countLostEvents(a.loader.DroppedEvents, a.loader.SkippedEvents)

	return nil
}

func (a *agent) countLostEvents(dropped, skipped func() (uint64, error)) {
	a.droppedSources = append(a.droppedSources, dropped)
	a.skippedSources = append(a.skippedSources, skipped)
}

func (a *agent) traceJobs() {
	for name, minor := range a.jobMinors {
		tracer, err := jobTracers[name](minor, a.debug)
		if err != nil {
			log.Printf("%s: job time not available: %v", name, err)
			continue
		}

		a.jobs = append(a.jobs, tracer)
		a.closers = append(a.closers, tracer.Close)
		a.countLostEvents(tracer.DroppedEvents, tracer.SkippedEvents)
	}
}

func (a *agent) openContainerMap() error {
	if a.mode == modeHost {
		h, err := podmap.NewHostMap(a.config.CgroupRootPath, "/proc", a.config.Interval)
		if err != nil {
			return err
		}

		a.containerInfo = h.ContainerInfo
		a.listContainers = h.ListContainers
		a.collector.SetCgroupIndexRebuildsSource(h.CgroupIndexRebuilds)

		return nil
	}

	p, err := podmap.NewPodMap(
		a.config.CgroupRootPath,
		a.config.CriSocketPath,
		a.config.Interval,
		a.config.CriTimeout,
		a.config.CacheTTL,
	)
	if err != nil {
		return err
	}

	a.containerInfo = func(cgroupID uint64, _ uint32) (podmap.ContainerInfo, error) {
		return p.ContainerInfo(cgroupID)
	}
	a.listContainers = p.ListContainers
	a.collector.SetCgroupIndexRebuildsSource(p.CgroupIndexRebuilds)
	a.closers = append(a.closers, p.Close)

	return nil
}

func (a *agent) controlAccess() error {
	if !a.policy.Active() {
		return nil
	}

	protected := a.nvidiaNodes.withNodes(a.nodes)
	access, err := startLSM(a.config, a.policy, protected, a.debug)
	if err != nil {
		return fmt.Errorf("lsm: access control not started: %w", err)
	}

	log.Printf("lsm: access control attached: %s devices=%d", a.policy, len(protected))
	if a.nvidiaNodes != nil {
		a.nvidiaNodes.access = access.tracer
	}

	a.access = access
	a.closers = append(a.closers, access.Close)
	a.droppedSources = append(a.droppedSources, access.tracer.DroppedEvents)
	a.collector.SetAccessPolicyMode(a.policy.Mode())

	return nil
}

func (a *agent) traceNvidia() error {
	if a.nvidiaNodes == nil {
		return nil
	}

	monitor, err := startNvidia(a.nvidiaNodes, a.config.SysfsModulePath, a.collector, a.containerInfo,
		a.config.Interval, a.debug)
	if err != nil {
		log.Printf("nvidia: hooks not attached, NVIDIA devices are not traced: %v", err)
	} else {
		a.nvidia = monitor
		a.closers = append(a.closers, monitor.Close)
		a.countLostEvents(monitor.tracer.DroppedEvents, monitor.tracer.SkippedEvents)
		a.collector.SetUnreadableCallsSource(monitor.tracer.UnreadableCalls)
	}

	if a.loader == nil && len(a.vfioDevices) == 0 && !a.nvidia.usable() {
		return errors.New("nvidia: no hooks attached, nothing to trace")
	}

	return nil
}

func (a *agent) traceVfio() error {
	if len(a.vfioDevices) == 0 {
		return nil
	}

	monitor, err := startVfio(a.vfioDevices, a.nodes, a.collector, a.containerInfo, a.config.Interval, a.debug)
	switch {
	case err == nil:
		log.Printf("vfio: hooks attached: devices=%d", len(a.vfioDevices))
		a.closers = append(a.closers, monitor.Close)
		a.countLostEvents(monitor.tracer.DroppedEvents, monitor.tracer.SkippedEvents)
	case a.loader == nil && !a.nvidia.usable():
		return fmt.Errorf("vfio: hooks not attached: %w", err)
	default:
		log.Printf("vfio: hooks not attached, VFIO devices are not traced: %v", err)
	}

	return nil
}

func (a *agent) setMetricSources() {
	a.collector.SetKernelDroppedSource(sumSources(a.droppedSources))
	a.collector.SetKernelSkippedSource(sumSources(a.skippedSources))
	a.collector.SetDeviceStatsSource(newDeviceStatsReader(a.statsDevices).Read)
	a.collector.SetTAIOffsetSource(taiOffset)
}

func (a *agent) loadScheduler() {
	scheduler, err := startSchedExt(a.config, a.drmDevices, a.debug)
	if err != nil {
		log.Printf("sched_ext: scheduler not loaded: %v", err)
	} else {
		log.Print("sched_ext: kubenpu scheduler attached")
		a.closers = append(a.closers, scheduler.Close)

		go scheduler.Watch(time.Second)
	}

	a.collector.SetSchedExtSource(func() (bool, map[string]uint64) {
		if scheduler == nil || !scheduler.Enabled() {
			return false, nil
		}

		stats, statsErr := scheduler.Stats()
		if statsErr != nil {
			return false, nil
		}

		return true, stats
	})
}
