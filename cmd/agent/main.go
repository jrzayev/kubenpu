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
	_ "github.com/jrzayev/kubenpu/pkg/hw/qaic"
	_ "github.com/jrzayev/kubenpu/pkg/hw/xe"
	"github.com/jrzayev/kubenpu/pkg/ivpujob"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/podmap"
	"github.com/jrzayev/kubenpu/pkg/sched"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

const ivpuVendor = "ivpu"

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

	if *debugFlag {
		fmt.Println("Debug mode enabled")
	}

	l, err := loader.NewLoader(*debugFlag)
	if err != nil {
		log.Fatalf("%+v", err)
	}

	defer func(loader *loader.Loader) {
		if cerr := loader.Close(); cerr != nil {
			log.Print(cerr)
		}
	}(l)

	paths := discovery.Paths{
		DriPath:        appConfig.DriPath,
		AccelPath:      appConfig.AccelPath,
		SysfsDriPath:   appConfig.SysfsDriPath,
		SysfsAccelPath: appConfig.SysfsAccelPath,
	}

	devices, err := discovery.Discover(paths)
	if err != nil {
		log.Fatal(err)
	}

	deviceMap := make(map[deviceNode]deviceMeta)
	var statsDevices []statsDevice
	hasIvpu := false

	for _, device := range devices {
		vendor := hw.GetVendor(device)
		if vendor == nil {
			log.Printf("Found unknown device: %v", device)
			continue
		}

		vendorID := hw.GetVendorID(vendor.Name())
		statsDevices = append(statsDevices, statsDevice{device: device, vendor: vendor})
		if vendor.Name() == ivpuVendor {
			hasIvpu = true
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

	err = l.Attach()
	if err != nil {
		log.Fatal(err)
	}

	var jobs *ivpujob.Tracer
	if hasIvpu {
		tracer, terr := ivpujob.New(*debugFlag)
		if terr != nil {
			log.Printf("ivpu: job time not available: %v", terr)
		} else {
			jobs = tracer

			defer func(t *ivpujob.Tracer) {
				if cerr := t.Close(); cerr != nil {
					log.Print(cerr)
				}
			}(tracer)
		}
	}

	var containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	var listContainers func() (map[podmap.ContainerInfo]struct{}, error)

	if *modeFlag == "k8s" {
		p, err := podmap.NewPodMap(
			appConfig.CgroupRootPath,
			appConfig.CriSocketPath,
			appConfig.Interval,
			appConfig.CriTimeout,
			appConfig.CacheTTL,
		)
		if err != nil {
			log.Fatal(err)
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
		h, err := podmap.NewHostMap(
			appConfig.CgroupRootPath,
			"/proc",
			appConfig.Interval,
		)
		if err != nil {
			log.Fatal(err)
		}

		containerInfo = h.ContainerInfo
		listContainers = h.ListContainers
	}

	droppedSources := []func() (uint64, error){l.DroppedEvents}
	skippedSources := []func() (uint64, error){l.SkippedEvents}
	if jobs != nil {
		droppedSources = append(droppedSources, jobs.DroppedEvents)
		skippedSources = append(skippedSources, jobs.SkippedEvents)
	}
	collector.SetKernelDroppedSource(sumSources(droppedSources))
	collector.SetKernelSkippedSource(sumSources(skippedSources))
	collector.SetDeviceStatsSource(newDeviceStatsReader(statsDevices).Read)
	collector.SetTAIOffsetSource(taiOffset)

	if appConfig.SchedExt {
		schedExt, serr := startSchedExt(appConfig, devices, *debugFlag)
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

	err = l.CreateReader()
	if err != nil {
		log.Fatal(err)
	}

	ready.Store(true)

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigs
		fmt.Println("\nReceived signal:", sig)

		ready.Store(false)

		ctx, cancel := context.WithTimeout(context.Background(), appConfig.ShutdownTimeout)
		defer cancel()

		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("Error shutting down metrics server: %v", err)
		}

		if err := l.CloseReader(); err != nil {
			log.Printf("Error closing ring buffer reader: %v", err)
		}

		if jobs != nil {
			if err := jobs.CloseReader(); err != nil {
				log.Printf("Error closing job ring buffer reader: %v", err)
			}
		}
	}()

	pruneCtx, stopPrune := context.WithCancel(context.Background())
	defer stopPrune()
	if listContainers != nil {
		go pruneSeries(pruneCtx, collector, listContainers)
	}

	queue := make(chan queueItem, appConfig.QueueSize)
	var workers sync.WaitGroup
	var readers sync.WaitGroup

	events := &pipeline{
		devices:       deviceMap,
		collector:     collector,
		containerInfo: containerInfo,
		lookupErrors:  newRateLimitedLogger(errorLogInterval),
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

	if jobs != nil {
		readers.Add(1)
		go func() {
			defer readers.Done()

			for {
				event, rerr := jobs.ReadEvent()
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

	fmt.Println("Starting agent")

	for {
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

	readers.Wait()
	close(queue)
	workers.Wait()
}
