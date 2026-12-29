//
// Created by Javid Rzayev on 10.08.26.
//

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/jrzayev/kubenpu/pkg/config"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	_ "github.com/jrzayev/kubenpu/pkg/hw/amdgpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/amdxdna"
	_ "github.com/jrzayev/kubenpu/pkg/hw/habanalabs"
	_ "github.com/jrzayev/kubenpu/pkg/hw/i915"
	_ "github.com/jrzayev/kubenpu/pkg/hw/ivpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/nvidia"
	_ "github.com/jrzayev/kubenpu/pkg/hw/qaic"
	_ "github.com/jrzayev/kubenpu/pkg/hw/tpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/vfio"
	_ "github.com/jrzayev/kubenpu/pkg/hw/xe"
	"github.com/jrzayev/kubenpu/pkg/jobtrace"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/lsm"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/podmap"
	"github.com/jrzayev/kubenpu/pkg/sched"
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

func main() {
	appConfig := config.Load()
	register := prometheus.NewRegistry()
	collector := metrics.NewCollector()
	register.MustRegister(collector)
	register.MustRegister(collectors.NewGoCollector())
	register.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	modeFlag := flag.String("mode", appConfig.Mode, "agent execution mode: k8s or host")
	versionFlag := flag.Bool("version", false, "print version information")
	debugFlag := flag.Bool("debug", appConfig.Debug, "enable debug logging")
	flag.Parse()

	if *modeFlag != "k8s" && *modeFlag != "host" {
		fmt.Fprintf(os.Stderr, "unknown mode %q, want k8s or host\n", *modeFlag)
		os.Exit(1)
	}

	if *modeFlag == "host" {
		fmt.Println("Host mode enabled")
	}

	if *versionFlag {
		fmt.Println("Version: ", appConfig.AppVersion)
		return
	}

	accessPolicy, err := lsm.NewPolicy(appConfig.LSM, appConfig.LSMAllowNamespaces, appConfig.LSMDenyNamespaces)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if *modeFlag == "host" && accessPolicy.Active() {
		fmt.Fprintf(os.Stderr, "LSM mode %s is not supported in host mode\n", accessPolicy.Mode())
		os.Exit(1)
	}

	vfioPciIDs, err := discovery.ParsePciIDs(appConfig.VfioPciIDs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "KUBENPU_VFIO_PCI_IDS:", err)
		os.Exit(1)
	}

	if *debugFlag {
		fmt.Println("Debug mode enabled")
	}

	paths := discovery.Paths{
		DriPath:         appConfig.DriPath,
		AccelPath:       appConfig.AccelPath,
		SysfsDriPath:    appConfig.SysfsDriPath,
		SysfsAccelPath:  appConfig.SysfsAccelPath,
		SysfsVfioPath:   appConfig.SysfsVfioPath,
		SysfsIommuPath:  appConfig.SysfsIommuPath,
		SysfsPciPath:    appConfig.SysfsPciPath,
		ProcNvidiaPath:  appConfig.ProcNvidiaPath,
		ProcDevicesPath: appConfig.ProcDevicesPath,
	}

	devices, err := discovery.Discover(paths, vfioPciIDs)
	if err != nil {
		log.Fatal(err)
	}

	drmDevices := slices.DeleteFunc(slices.Clone(devices), func(d discovery.Device) bool {
		return d.IsVfio() || d.IsNvidia()
	})

	var nvidiaNodes *nvidiaDevices
	if discovery.HasNvidia(devices, paths) {
		nvidiaNodes = newNvidiaDevices(paths, collector, devices)
	}

	var l *loader.Loader
	if len(drmDevices) > 0 || (len(devices) == 0 && nvidiaNodes == nil) {
		l, err = loader.NewLoader(*debugFlag)
	} else {
		err = loader.CheckKernel()
	}
	if err != nil {
		log.Fatalf("%+v", err)
	}

	if l != nil {
		defer func(loader *loader.Loader) {
			if cerr := loader.Close(); cerr != nil {
				log.Print(cerr)
			}
		}(l)
	}

	deviceMap := make(map[deviceNode]deviceMeta)
	var statsDevices []statsDevice
	var vfioDevices []statsDevice
	jobVendors := make(map[string]uint32)

	for _, device := range devices {
		vendor := hw.GetVendor(device)
		if vendor == nil {
			log.Printf("Found unknown device: %v", device)
			continue
		}

		if device.IsNvidia() {
			continue
		}

		vendorID := hw.GetVendorID(vendor.Name())
		statsDevices = append(statsDevices, statsDevice{device: device, vendor: vendor})
		if _, ok := jobTracers[vendor.Name()]; ok {
			jobVendors[vendor.Name()] = device.Nodes[0].Minor
		}

		collector.SetDeviceInfo(
			device.PciAddress,
			vendor.Name(),
			device.DriverName,
			device.PciID,
			device.NumaNode,
		)

		for _, node := range device.Nodes {
			deviceMap[deviceNode{
				major: node.Major,
				minor: node.Minor,
			}] = deviceMeta{
				pciAddress: device.PciAddress,
				vendor:     vendor.Name(),
			}
		}

		if device.IsVfio() {
			vfioDevices = append(vfioDevices, statsDevice{device: device, vendor: vendor})
			continue
		}

		for _, node := range device.Nodes {
			err = l.AddDevice(node.Major, node.Minor, vendorID)
			if err != nil {
				log.Fatal(err)
			}
		}

		err = l.AddVendorIoctls(vendorID, vendor)
		if err != nil {
			log.Fatal(err)
		}
	}

	if l != nil {
		err = l.Attach()
		if err != nil {
			log.Fatal(err)
		}
	}

	var jobs []*jobtrace.Tracer
	for name, minor := range jobVendors {
		tracer, terr := jobTracers[name](minor, *debugFlag)
		if terr != nil {
			log.Printf("%s: job time not available: %v", name, terr)
			continue
		}

		jobs = append(jobs, tracer)

		defer func(t *jobtrace.Tracer) {
			if cerr := t.Close(); cerr != nil {
				log.Print(cerr)
			}
		}(tracer)
	}

	var containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	var listContainers func() (map[podmap.ContainerInfo]struct{}, error)

	if *modeFlag == "k8s" {
		p, perr := podmap.NewPodMap(
			appConfig.CgroupRootPath,
			appConfig.CriSocketPath,
			appConfig.Interval,
			appConfig.CriTimeout,
			appConfig.CacheTTL,
		)
		if perr != nil {
			log.Fatal(perr)
		}

		containerInfo = func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error) {
			return p.ContainerInfo(cgroupID)
		}

		listContainers = p.ListContainers

		collector.SetCgroupIndexRebuildsSource(p.CgroupIndexRebuilds)

		defer func() {
			if cerr := p.Close(); cerr != nil {
				log.Print(cerr)
			}
		}()
	} else {
		h, herr := podmap.NewHostMap(
			appConfig.CgroupRootPath,
			"/proc",
			appConfig.Interval,
		)
		if herr != nil {
			log.Fatal(herr)
		}

		containerInfo = h.ContainerInfo
		listContainers = h.ListContainers

		collector.SetCgroupIndexRebuildsSource(h.CgroupIndexRebuilds)
	}

	var droppedSources, skippedSources []func() (uint64, error)
	if l != nil {
		droppedSources = append(droppedSources, l.DroppedEvents)
		skippedSources = append(skippedSources, l.SkippedEvents)
	}
	for _, tracer := range jobs {
		droppedSources = append(droppedSources, tracer.DroppedEvents)
		skippedSources = append(skippedSources, tracer.SkippedEvents)
	}

	var access *accessControl
	var podInfo func(cgroupID uint64) (podmap.ContainerInfo, bool)
	if accessPolicy.Active() {
		protected := nvidiaNodes.withNodes(deviceMap)
		access, err = startLSM(appConfig, accessPolicy, protected, *debugFlag)
		if err != nil {
			log.Fatalf("lsm: access control not started: %v", err)
		}

		log.Printf("lsm: access control attached: %s devices=%d", accessPolicy, len(protected))
		if nvidiaNodes != nil {
			nvidiaNodes.access = access.tracer
		}

		defer func(a *accessControl) {
			if cerr := a.Close(); cerr != nil {
				log.Print(cerr)
			}
		}(access)

		podInfo = access.syncer.PodInfo
		droppedSources = append(droppedSources, access.tracer.DroppedEvents)
		collector.SetAccessPolicyMode(accessPolicy.Mode())
	}

	var nvidiaTracer *nvidiaMonitor
	if nvidiaNodes != nil {
		var nerr error
		nvidiaTracer, nerr = startNvidia(nvidiaNodes, appConfig.SysfsModulePath, collector, containerInfo,
			appConfig.Interval, *debugFlag)
		if nerr != nil {
			log.Printf("nvidia: hooks not attached, NVIDIA devices are not traced: %v", nerr)
		} else {
			defer func() {
				if cerr := nvidiaTracer.Close(); cerr != nil {
					log.Print(cerr)
				}
			}()

			droppedSources = append(droppedSources, nvidiaTracer.tracer.DroppedEvents)
			skippedSources = append(skippedSources, nvidiaTracer.tracer.SkippedEvents)
			collector.SetUnreadableCallsSource(nvidiaTracer.tracer.UnreadableCalls)
		}

		if l == nil && len(vfioDevices) == 0 && !nvidiaTracer.usable() {
			log.Fatal("nvidia: no hooks attached, nothing to trace")
		}
	}

	if len(vfioDevices) > 0 {
		monitor, verr := startVfio(vfioDevices, deviceMap, collector, containerInfo, appConfig.Interval, *debugFlag)
		switch {
		case verr == nil:
			log.Printf("vfio: hooks attached: devices=%d", len(vfioDevices))

			defer func() {
				if cerr := monitor.Close(); cerr != nil {
					log.Print(cerr)
				}
			}()

			droppedSources = append(droppedSources, monitor.tracer.DroppedEvents)
			skippedSources = append(skippedSources, monitor.tracer.SkippedEvents)
		case l == nil && !nvidiaTracer.usable():
			log.Fatalf("vfio: hooks not attached: %v", verr)
		default:
			log.Printf("vfio: hooks not attached, VFIO devices are not traced: %v", verr)
		}
	}

	collector.SetKernelDroppedSource(sumSources(droppedSources))
	collector.SetKernelSkippedSource(sumSources(skippedSources))
	collector.SetDeviceStatsSource(newDeviceStatsReader(statsDevices).Read)
	collector.SetTAIOffsetSource(taiOffset)

	if appConfig.SchedExt {
		schedExt, serr := startSchedExt(appConfig, drmDevices, *debugFlag)
		if serr != nil {
			log.Printf("sched_ext: scheduler not loaded: %v", serr)
		} else {
			log.Print("sched_ext: kubenpu scheduler attached")

			defer func(s *sched.Scheduler) {
				if cerr := s.Close(); cerr != nil {
					log.Print(cerr)
				}
			}(schedExt)

			go schedExt.Watch(time.Second)
		}

		collector.SetSchedExtSource(func() (bool, map[string]uint64) {
			if schedExt == nil || !schedExt.Enabled() {
				return false, nil
			}

			stats, statsErr := schedExt.Stats()
			if statsErr != nil {
				return false, nil
			}

			return true, stats
		})
	}

	var ready atomic.Bool

	srv := metrics.NewServer(
		net.JoinHostPort(
			appConfig.Host,
			strconv.Itoa(appConfig.Port),
		),
		ready.Load,
		register,
	)

	go func() {
		if rerr := srv.Run(); rerr != nil {
			log.Fatalf("Metrics server error: %v", rerr)
		}
	}()

	if l != nil {
		err = l.CreateReader()
		if err != nil {
			log.Fatal(err)
		}
	}

	ready.Store(true)

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	stopped := make(chan struct{})

	go func() {
		defer close(stopped)

		sig := <-sigs
		fmt.Println("\nReceived signal:", sig)

		ready.Store(false)

		ctx, cancel := context.WithTimeout(context.Background(), appConfig.ShutdownTimeout)
		defer cancel()

		if serr := srv.Shutdown(ctx); serr != nil {
			log.Printf("Error shutting down metrics server: %v", serr)
		}

		if l != nil {
			if cerr := l.CloseReader(); cerr != nil {
				log.Printf("Error closing ring buffer reader: %v", cerr)
			}
		}

		for _, tracer := range jobs {
			if cerr := tracer.CloseReader(); cerr != nil {
				log.Printf("Error closing job ring buffer reader: %v", cerr)
			}
		}

		if access != nil {
			if cerr := access.tracer.CloseReader(); cerr != nil {
				log.Printf("Error closing access ring buffer reader: %v", cerr)
			}
		}

		if nvidiaTracer != nil {
			if cerr := nvidiaTracer.tracer.CloseReader(); cerr != nil {
				log.Printf("Error closing nvidia ring buffer reader: %v", cerr)
			}
		}
	}()

	pruneCtx, stopPrune := context.WithCancel(context.Background())
	defer stopPrune()
	go pruneSeries(pruneCtx, collector, listContainers)

	queue := make(chan queueItem, appConfig.QueueSize)
	var workers sync.WaitGroup
	var readers sync.WaitGroup

	events := &pipeline{
		devices:       deviceMap,
		nvidia:        nvidiaNodes,
		collector:     collector,
		containerInfo: containerInfo,
		podInfo:       podInfo,
		lookupErrors:  newRateLimitedLogger(errorLogInterval),
		accessDenials: newRateLimitedLogger(errorLogInterval),
		accessMode:    accessPolicy.Mode(),
	}
	readErrors := newRateLimitedLogger(errorLogInterval)

	enqueue := func(item queueItem) {
		select {
		case queue <- item:
		default:
			collector.IncEventsDropped(metrics.ReasonQueueFull)
		}
	}

	workers.Add(1)
	go func() {
		defer workers.Done()

		for item := range queue {
			events.handle(item)
		}
	}()

	for _, tracer := range jobs {
		readers.Add(1)
		go func() {
			defer readers.Done()

			for {
				event, rerr := tracer.ReadEvent()
				if errors.Is(rerr, ringbuf.ErrClosed) {
					return
				}
				if rerr != nil {
					readErrors.Print(rerr)
					continue
				}

				enqueue(queueItem{job: event, isJob: true})
			}
		}()
	}

	if access != nil {
		readers.Add(1)
		go func() {
			defer readers.Done()

			for {
				event, rerr := access.tracer.ReadEvent()
				if errors.Is(rerr, ringbuf.ErrClosed) {
					return
				}
				if rerr != nil {
					readErrors.Print(rerr)
					continue
				}

				enqueue(queueItem{access: event, isAccess: true})
			}
		}()
	}

	if nvidiaTracer != nil {
		readers.Add(1)
		go func() {
			defer readers.Done()

			for {
				event, rerr := nvidiaTracer.tracer.ReadEvent()
				if errors.Is(rerr, ringbuf.ErrClosed) {
					return
				}
				if rerr != nil {
					readErrors.Print(rerr)
					continue
				}

				enqueue(queueItem{ioctl: event})
			}
		}()
	}

	holders, err := snapshotOpenDevices(nvidiaNodes.withNodes(deviceMap), *debugFlag)
	if err != nil {
		log.Printf("devices open at start not available: %v", err)
	}
	for _, holder := range holders {
		queue <- queueItem{open: holder, isOpen: true}
	}

	fmt.Println("Starting agent")

	for l != nil {
		event, err := l.ReadEvent()
		if errors.Is(err, ringbuf.ErrClosed) {
			break
		}
		if err != nil {
			readErrors.Print(err)
			continue
		}

		enqueue(queueItem{ioctl: event})
	}

	<-stopped
	readers.Wait()
	close(queue)
	workers.Wait()
}
