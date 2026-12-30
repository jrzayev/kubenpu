//
// Created by Javid Rzayev on 12.08.26.
//

package metrics

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	ReasonDeviceUnknown     = "device_unknown"
	ReasonNotPod            = "not_pod"
	ReasonNotIndexed        = "not_indexed"
	ReasonContainerNotFound = "container_not_found"
	ReasonQueueFull         = "queue_full"
	ReasonLookupError       = "lookup_error"
	ReasonRingbufFull       = "ringbuf_full"
	ReasonProgramSkipped    = "program_skipped"
	ReasonMemoryUnreadable  = "user_memory_unreadable"
)

var dropReasons = []string{
	ReasonDeviceUnknown,
	ReasonNotPod,
	ReasonNotIndexed,
	ReasonContainerNotFound,
	ReasonQueueFull,
	ReasonLookupError,
}

var durationBuckets = []float64{0.00001, 0.0001, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5}

type Container struct {
	Namespace string
	Pod       string
	Name      string
}

type Target struct {
	Container Container
	Device    string
	Vendor    string
}

type DMATarget struct {
	Container Container
	Vendor    string
}

type GPU struct {
	Device string
	Vendor string
}

type IoctlCall struct {
	Kind       string
	Errno      string
	Duration   time.Duration
	AllocBytes uint64
	SubmitTAI  uint64
}

type DeviceStats struct {
	Device          string
	Vendor          string
	Busy            time.Duration
	MemoryUsedBytes uint64
	HasBusy         bool
	HasMemoryUsed   bool
}

type kindSeries struct {
	count       uint64
	errors      map[string]uint64
	durationSum time.Duration
	buckets     []uint64
}

type targetSeries struct {
	kinds         map[string]*kindSeries
	allocBytes    uint64
	lastSubmitTAI uint64
	jobInflight   time.Duration
	jobs          uint64
	openAtStart   uint64
	accessDenied  uint64
	interrupts    map[string]uint64
	hasAlloc      bool
	hasSubmit     bool
	hasJob        bool
}

type deviceKey struct {
	device   string
	vendor   string
	driver   string
	pciID    string
	numaNode string
}

type Collector struct {
	mu sync.Mutex

	targets            map[Target]*targetSeries
	absentSince        map[Container]time.Time
	eventsDroppedTotal map[string]uint64
	deviceInfo         map[deviceKey]struct{}
	accessPolicyMode   string
	openDevices        map[Target]uint64
	dmaMapped          map[DMATarget]uint64
	gpuMemory          map[string]map[Target]uint64
	busyComputeUnits   map[Target]uint64
	computeUnits       map[GPU]uint64

	cgroupIndexRebuildsSource func() uint64
	kernelDroppedSource       func() (uint64, error)
	kernelSkippedSource       func() (uint64, error)
	unreadableCallsSource     func() (uint64, error)
	schedExtSource            func() (bool, map[string]uint64)
	deviceStatsSource         func() []DeviceStats
	taiOffsetSource           func() (time.Duration, error)

	ioctlDesc           *prometheus.Desc
	ioctlErrorsDesc     *prometheus.Desc
	ioctlDurationDesc   *prometheus.Desc
	allocBytesDesc      *prometheus.Desc
	lastSubmitDesc      *prometheus.Desc
	jobInflightDesc     *prometheus.Desc
	jobsDesc            *prometheus.Desc
	openAtStartDesc     *prometheus.Desc
	deviceBusyDesc      *prometheus.Desc
	deviceMemoryDesc    *prometheus.Desc
	eventsDroppedDesc   *prometheus.Desc
	cgroupRebuildsDesc  *prometheus.Desc
	deviceInfoDesc      *prometheus.Desc
	schedExtEnabledDesc *prometheus.Desc
	schedExtEventsDesc  *prometheus.Desc
	accessDeniedDesc    *prometheus.Desc
	accessPolicyDesc    *prometheus.Desc
	deviceOpenDesc      *prometheus.Desc
	dmaMappedDesc       *prometheus.Desc
	interruptsDesc      *prometheus.Desc
	gpuMemoryDesc       *prometheus.Desc
	busyUnitsDesc       *prometheus.Desc
	computeUnitsDesc    *prometheus.Desc
}

func NewCollector() *Collector {
	dropped := make(map[string]uint64, len(dropReasons))
	for _, reason := range dropReasons {
		dropped[reason] = 0
	}

	return &Collector{
		targets:            make(map[Target]*targetSeries),
		absentSince:        make(map[Container]time.Time),
		eventsDroppedTotal: dropped,
		deviceInfo:         make(map[deviceKey]struct{}),
		gpuMemory:          make(map[string]map[Target]uint64),

		ioctlDesc: prometheus.NewDesc(
			"kubenpu_ioctl_total",
			"Total number of ioctls",
			[]string{"namespace", "pod", "container", "device", "vendor", "kind"},
			nil,
		),
		ioctlErrorsDesc: prometheus.NewDesc(
			"kubenpu_ioctl_errors_total",
			"Total number of ioctls that returned an error",
			[]string{"namespace", "pod", "container", "device", "vendor", "kind", "errno"},
			nil,
		),
		ioctlDurationDesc: prometheus.NewDesc(
			"kubenpu_ioctl_duration_seconds",
			"Time spent inside ioctls",
			[]string{"namespace", "pod", "container", "device", "vendor", "kind"},
			nil,
		),
		allocBytesDesc: prometheus.NewDesc(
			"kubenpu_alloc_bytes_total",
			"Total bytes requested by successful alloc ioctls",
			[]string{"namespace", "pod", "container", "device", "vendor"},
			nil,
		),
		lastSubmitDesc: prometheus.NewDesc(
			"kubenpu_last_submit_timestamp_seconds",
			"Unix time of the last successful submit",
			[]string{"namespace", "pod", "container", "device", "vendor"},
			nil,
		),
		jobInflightDesc: prometheus.NewDesc(
			"kubenpu_job_inflight_seconds_total",
			"Total time between submit and completion of finished device jobs",
			[]string{"namespace", "pod", "container", "device", "vendor"},
			nil,
		),
		jobsDesc: prometheus.NewDesc(
			"kubenpu_jobs_total",
			"Total number of finished device jobs",
			[]string{"namespace", "pod", "container", "device", "vendor"},
			nil,
		),
		openAtStartDesc: prometheus.NewDesc(
			"kubenpu_device_open_at_start",
			"Number of processes that had the device open when the agent started",
			[]string{"namespace", "pod", "container", "device", "vendor"},
			nil,
		),
		deviceBusyDesc: prometheus.NewDesc(
			"kubenpu_device_busy_seconds_total",
			"Total time the device spent executing jobs",
			[]string{"device", "vendor"},
			nil,
		),
		deviceMemoryDesc: prometheus.NewDesc(
			"kubenpu_device_memory_used_bytes",
			"Device memory in use",
			[]string{"device", "vendor"},
			nil,
		),
		eventsDroppedDesc: prometheus.NewDesc(
			"kubenpu_events_dropped_total",
			"Total number of dropped events",
			[]string{"reason"},
			nil,
		),
		cgroupRebuildsDesc: prometheus.NewDesc(
			"kubenpu_cgroup_index_rebuilds_total",
			"Total number of cgroup index rebuilds",
			nil,
			nil,
		),
		deviceInfoDesc: prometheus.NewDesc(
			"kubenpu_device_info",
			"Device information",
			[]string{"device", "vendor", "driver", "pci_id", "numa_node"},
			nil,
		),
		schedExtEnabledDesc: prometheus.NewDesc(
			"kubenpu_sched_ext_enabled",
			"Whether the kubenpu sched_ext scheduler is attached",
			nil,
			nil,
		),
		schedExtEventsDesc: prometheus.NewDesc(
			"kubenpu_sched_ext_events_total",
			"Total number of sched_ext placement decisions",
			[]string{"event"},
			nil,
		),
		accessDeniedDesc: prometheus.NewDesc(
			"kubenpu_access_denied_total",
			"Total number of device opens forbidden by the access policy, audit mode does not block them",
			[]string{"namespace", "pod", "container", "device", "vendor", "mode"},
			nil,
		),
		accessPolicyDesc: prometheus.NewDesc(
			"kubenpu_access_policy_info",
			"Active device access policy",
			[]string{"mode"},
			nil,
		),
		deviceOpenDesc: prometheus.NewDesc(
			"kubenpu_device_open",
			"Number of processes that hold the VFIO device now",
			[]string{"namespace", "pod", "container", "device", "vendor"},
			nil,
		),
		dmaMappedDesc: prometheus.NewDesc(
			"kubenpu_dma_mapped_bytes",
			"Bytes mapped for DMA of VFIO devices",
			[]string{"namespace", "pod", "container", "vendor"},
			nil,
		),
		interruptsDesc: prometheus.NewDesc(
			"kubenpu_interrupts_total",
			"Total number of interrupts sent by the VFIO device",
			[]string{"namespace", "pod", "container", "device", "vendor", "vector"},
			nil,
		),
		gpuMemoryDesc: prometheus.NewDesc(
			"kubenpu_gpu_memory_allocated_bytes",
			"GPU memory requested through the driver and not freed yet, device is empty when the GPU is not known",
			[]string{"namespace", "pod", "container", "device", "vendor"},
			nil,
		),
		busyUnitsDesc: prometheus.NewDesc(
			"kubenpu_gpu_compute_units_busy",
			"GPU compute units that were busy at the moment of the last reading, a sample and not an average",
			[]string{"namespace", "pod", "container", "device", "vendor"},
			nil,
		),
		computeUnitsDesc: prometheus.NewDesc(
			"kubenpu_gpu_compute_units",
			"Number of compute units of the GPU",
			[]string{"device", "vendor"},
			nil,
		),
	}
}

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.ioctlDesc
	ch <- c.ioctlErrorsDesc
	ch <- c.ioctlDurationDesc
	ch <- c.allocBytesDesc
	ch <- c.lastSubmitDesc
	ch <- c.jobInflightDesc
	ch <- c.jobsDesc
	ch <- c.openAtStartDesc
	ch <- c.deviceBusyDesc
	ch <- c.deviceMemoryDesc
	ch <- c.eventsDroppedDesc
	ch <- c.cgroupRebuildsDesc
	ch <- c.deviceInfoDesc
	ch <- c.schedExtEnabledDesc
	ch <- c.schedExtEventsDesc
	ch <- c.accessDeniedDesc
	ch <- c.accessPolicyDesc
	ch <- c.deviceOpenDesc
	ch <- c.dmaMappedDesc
	ch <- c.interruptsDesc
	ch <- c.gpuMemoryDesc
	ch <- c.busyUnitsDesc
	ch <- c.computeUnitsDesc
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	c.collectDeviceStats(ch)

	c.mu.Lock()
	defer c.mu.Unlock()

	c.collectTargets(ch)
	c.collectVfio(ch)
	c.collectGPU(ch)

	for reason, value := range c.eventsDroppedTotal {
		ch <- prometheus.MustNewConstMetric(
			c.eventsDroppedDesc,
			prometheus.CounterValue,
			float64(value),
			reason,
		)
	}

	c.collectKernelDrops(ch, c.kernelDroppedSource, ReasonRingbufFull)
	c.collectKernelDrops(ch, c.kernelSkippedSource, ReasonProgramSkipped)
	c.collectKernelDrops(ch, c.unreadableCallsSource, ReasonMemoryUnreadable)

	var cgroupRebuilds uint64
	if c.cgroupIndexRebuildsSource != nil {
		cgroupRebuilds = c.cgroupIndexRebuildsSource()
	}

	ch <- prometheus.MustNewConstMetric(
		c.cgroupRebuildsDesc,
		prometheus.CounterValue,
		float64(cgroupRebuilds),
	)

	for k := range c.deviceInfo {
		ch <- prometheus.MustNewConstMetric(
			c.deviceInfoDesc,
			prometheus.GaugeValue,
			1,
			k.device,
			k.vendor,
			k.driver,
			k.pciID,
			k.numaNode,
		)
	}

	if c.accessPolicyMode != "" {
		ch <- prometheus.MustNewConstMetric(
			c.accessPolicyDesc,
			prometheus.GaugeValue,
			1,
			c.accessPolicyMode,
		)
	}

	if c.schedExtSource != nil {
		enabled, events := c.schedExtSource()

		value := 0.0
		if enabled {
			value = 1
		}

		ch <- prometheus.MustNewConstMetric(
			c.schedExtEnabledDesc,
			prometheus.GaugeValue,
			value,
		)

		for event, count := range events {
			ch <- prometheus.MustNewConstMetric(
				c.schedExtEventsDesc,
				prometheus.CounterValue,
				float64(count),
				event,
			)
		}
	}
}

func (c *Collector) collectKernelDrops(ch chan<- prometheus.Metric, source func() (uint64, error), reason string) {
	if source == nil {
		return
	}

	lost, err := source()
	if err != nil {
		return
	}

	ch <- prometheus.MustNewConstMetric(
		c.eventsDroppedDesc,
		prometheus.CounterValue,
		float64(lost),
		reason,
	)
}

func (c *Collector) collectDeviceStats(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	source := c.deviceStatsSource
	c.mu.Unlock()

	if source == nil {
		return
	}

	for _, stats := range source() {
		if stats.HasBusy {
			ch <- prometheus.MustNewConstMetric(
				c.deviceBusyDesc,
				prometheus.CounterValue,
				stats.Busy.Seconds(),
				stats.Device,
				stats.Vendor,
			)
		}

		if stats.HasMemoryUsed {
			ch <- prometheus.MustNewConstMetric(
				c.deviceMemoryDesc,
				prometheus.GaugeValue,
				float64(stats.MemoryUsedBytes),
				stats.Device,
				stats.Vendor,
			)
		}
	}
}

func (c *Collector) collectTargets(ch chan<- prometheus.Metric) {
	var taiOffset time.Duration
	hasOffset := false

	if c.taiOffsetSource != nil {
		offset, err := c.taiOffsetSource()
		if err == nil {
			taiOffset = offset
			hasOffset = true
		}
	}

	for target, series := range c.targets {
		labels := []string{
			target.Container.Namespace,
			target.Container.Pod,
			target.Container.Name,
			target.Device,
			target.Vendor,
		}

		for kind, ks := range series.kinds {
			c.collectKind(ch, ks, append(labels[:len(labels):len(labels)], kind))
		}

		if series.hasAlloc {
			ch <- prometheus.MustNewConstMetric(
				c.allocBytesDesc,
				prometheus.CounterValue,
				float64(series.allocBytes),
				labels...,
			)
		}

		if series.hasSubmit && hasOffset {
			ch <- prometheus.MustNewConstMetric(
				c.lastSubmitDesc,
				prometheus.GaugeValue,
				float64(series.lastSubmitTAI)/float64(time.Second)-taiOffset.Seconds(),
				labels...,
			)
		}

		if series.hasJob {
			ch <- prometheus.MustNewConstMetric(
				c.jobInflightDesc,
				prometheus.CounterValue,
				series.jobInflight.Seconds(),
				labels...,
			)

			ch <- prometheus.MustNewConstMetric(
				c.jobsDesc,
				prometheus.CounterValue,
				float64(series.jobs),
				labels...,
			)
		}

		if series.openAtStart > 0 {
			ch <- prometheus.MustNewConstMetric(
				c.openAtStartDesc,
				prometheus.GaugeValue,
				float64(series.openAtStart),
				labels...,
			)
		}

		if series.accessDenied > 0 {
			ch <- prometheus.MustNewConstMetric(
				c.accessDeniedDesc,
				prometheus.CounterValue,
				float64(series.accessDenied),
				append(labels[:len(labels):len(labels)], c.accessPolicyMode)...,
			)
		}

		for vector, count := range series.interrupts {
			ch <- prometheus.MustNewConstMetric(
				c.interruptsDesc,
				prometheus.CounterValue,
				float64(count),
				append(labels[:len(labels):len(labels)], vector)...,
			)
		}
	}
}

func (c *Collector) collectVfio(ch chan<- prometheus.Metric) {
	for target, processes := range c.openDevices {
		ch <- prometheus.MustNewConstMetric(
			c.deviceOpenDesc,
			prometheus.GaugeValue,
			float64(processes),
			target.Container.Namespace,
			target.Container.Pod,
			target.Container.Name,
			target.Device,
			target.Vendor,
		)
	}

	for target, bytes := range c.dmaMapped {
		ch <- prometheus.MustNewConstMetric(
			c.dmaMappedDesc,
			prometheus.GaugeValue,
			float64(bytes),
			target.Container.Namespace,
			target.Container.Pod,
			target.Container.Name,
			target.Vendor,
		)
	}
}

func (c *Collector) collectGPU(ch chan<- prometheus.Metric) {
	collect := func(desc *prometheus.Desc, values map[Target]uint64) {
		for target, value := range values {
			ch <- prometheus.MustNewConstMetric(
				desc,
				prometheus.GaugeValue,
				float64(value),
				target.Container.Namespace,
				target.Container.Pod,
				target.Container.Name,
				target.Device,
				target.Vendor,
			)
		}
	}

	for _, allocated := range c.gpuMemory {
		collect(c.gpuMemoryDesc, allocated)
	}
	collect(c.busyUnitsDesc, c.busyComputeUnits)

	for gpu, units := range c.computeUnits {
		ch <- prometheus.MustNewConstMetric(
			c.computeUnitsDesc,
			prometheus.GaugeValue,
			float64(units),
			gpu.Device,
			gpu.Vendor,
		)
	}
}

func (c *Collector) collectKind(ch chan<- prometheus.Metric, ks *kindSeries, labels []string) {
	ch <- prometheus.MustNewConstMetric(
		c.ioctlDesc,
		prometheus.CounterValue,
		float64(ks.count),
		labels...,
	)

	for errno, value := range ks.errors {
		ch <- prometheus.MustNewConstMetric(
			c.ioctlErrorsDesc,
			prometheus.CounterValue,
			float64(value),
			append(labels[:len(labels):len(labels)], errno)...,
		)
	}

	buckets := make(map[float64]uint64, len(durationBuckets))
	var cumulative uint64
	for i, bound := range durationBuckets {
		cumulative += ks.buckets[i]
		buckets[bound] = cumulative
	}

	ch <- prometheus.MustNewConstHistogram(
		c.ioctlDurationDesc,
		ks.count,
		ks.durationSum.Seconds(),
		buckets,
		labels...,
	)
}

func (c *Collector) target(t Target) *targetSeries {
	delete(c.absentSince, t.Container)

	series, ok := c.targets[t]
	if !ok {
		series = &targetSeries{kinds: make(map[string]*kindSeries), interrupts: make(map[string]uint64)}
		c.targets[t] = series
	}

	return series
}

func (c *Collector) RecordIoctl(t Target, call IoctlCall) {
	c.mu.Lock()
	defer c.mu.Unlock()

	series := c.target(t)

	ks, ok := series.kinds[call.Kind]
	if !ok {
		ks = &kindSeries{
			errors:  make(map[string]uint64),
			buckets: make([]uint64, len(durationBuckets)),
		}
		series.kinds[call.Kind] = ks
	}

	ks.count++
	ks.durationSum += call.Duration

	seconds := call.Duration.Seconds()
	for i, bound := range durationBuckets {
		if seconds <= bound {
			ks.buckets[i]++
			break
		}
	}

	if call.Errno != "" {
		ks.errors[call.Errno]++
	}

	if call.AllocBytes > 0 {
		series.allocBytes += call.AllocBytes
		series.hasAlloc = true
	}

	if call.SubmitTAI > 0 {
		series.lastSubmitTAI = max(series.lastSubmitTAI, call.SubmitTAI)
		series.hasSubmit = true
	}
}

func (c *Collector) RecordJob(t Target, inflight time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	series := c.target(t)
	series.jobInflight += inflight
	series.jobs++
	series.hasJob = true
}

func (c *Collector) RecordOpenAtStart(t Target) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.target(t).openAtStart++
}

func (c *Collector) RecordAccessDenied(t Target) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.target(t).accessDenied++
}

func (c *Collector) RecordInterrupts(t Target, vector string, count uint64) {
	if count == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.target(t).interrupts[vector] += count
}

func (c *Collector) SetOpenDevices(open map[Target]uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.openDevices = open
}

func (c *Collector) SetDMAMapped(mapped map[DMATarget]uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.dmaMapped = mapped
}

func (c *Collector) SetGPUMemory(vendor string, allocated map[Target]uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.gpuMemory[vendor] = allocated
}

func (c *Collector) SetComputeUnits(busy map[Target]uint64, total map[GPU]uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.busyComputeUnits = busy
	c.computeUnits = total
}

func (c *Collector) PruneContainers(live map[Container]struct{}, now time.Time, retention time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	targets := make(map[Target]*targetSeries, len(c.targets))
	for t, series := range c.targets {
		if _, ok := live[t.Container]; ok {
			delete(c.absentSince, t.Container)
			targets[t] = series
			continue
		}

		since, ok := c.absentSince[t.Container]
		if !ok {
			c.absentSince[t.Container] = now
		}
		if !ok || now.Sub(since) < retention {
			targets[t] = series
		}
	}
	c.targets = targets

	absentSince := make(map[Container]time.Time, len(c.absentSince))
	for container, since := range c.absentSince {
		if now.Sub(since) < retention {
			absentSince[container] = since
		}
	}
	c.absentSince = absentSince
}

func (c *Collector) IncEventsDropped(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.eventsDroppedTotal[reason]++
}

func (c *Collector) SetCgroupIndexRebuildsSource(source func() uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.cgroupIndexRebuildsSource = source
}

func (c *Collector) SetKernelDroppedSource(source func() (uint64, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.kernelDroppedSource = source
}

func (c *Collector) SetKernelSkippedSource(source func() (uint64, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.kernelSkippedSource = source
}

func (c *Collector) SetUnreadableCallsSource(source func() (uint64, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.unreadableCallsSource = source
}

func (c *Collector) SetSchedExtSource(source func() (bool, map[string]uint64)) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.schedExtSource = source
}

func (c *Collector) SetAccessPolicyMode(mode string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.accessPolicyMode = mode
}

func (c *Collector) SetDeviceStatsSource(source func() []DeviceStats) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.deviceStatsSource = source
}

func (c *Collector) SetTAIOffsetSource(source func() (time.Duration, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.taiOffsetSource = source
}

func (c *Collector) SetDeviceInfo(device string, vendor string, driver string, pciID string, numaNode string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for key := range c.deviceInfo {
		if key.device == device {
			delete(c.deviceInfo, key)
		}
	}

	c.deviceInfo[deviceKey{
		device:   device,
		vendor:   vendor,
		driver:   driver,
		pciID:    pciID,
		numaNode: numaNode,
	}] = struct{}{}
}
