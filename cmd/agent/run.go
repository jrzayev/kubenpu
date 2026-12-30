package main

import (
	"context"
	"errors"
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
	"github.com/jrzayev/kubenpu/pkg/jobtrace"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/lsm"
	"github.com/jrzayev/kubenpu/pkg/metrics"
)

const readRetryDelay = 100 * time.Millisecond

func (a *agent) run() error {
	var ready atomic.Bool
	srv := a.startServer(ready.Load)

	if a.loader != nil {
		if err := a.loader.CreateReader(); err != nil {
			return err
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
		a.stop(srv)
	}()

	pruneCtx, stopPrune := context.WithCancel(context.Background())
	defer stopPrune()
	go pruneSeries(pruneCtx, a.collector, a.listContainers, a.newDevices.check)

	a.processEvents(stopped)

	return nil
}

func (a *agent) startServer(ready func() bool) *metrics.Server {
	srv := metrics.NewServer(net.JoinHostPort(a.config.Host, strconv.Itoa(a.config.Port)), ready, a.registry)

	go func() {
		if err := srv.Run(); err != nil {
			log.Fatalf("Metrics server error: %v", err)
		}
	}()

	return srv
}

func (a *agent) stop(srv *metrics.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), a.config.ShutdownTimeout)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("Error shutting down metrics server: %v", err)
	}

	if a.loader != nil {
		if err := a.loader.CloseReader(); err != nil {
			log.Printf("Error closing ring buffer reader: %v", err)
		}
	}

	for _, tracer := range a.jobs {
		if err := tracer.CloseReader(); err != nil {
			log.Printf("Error closing job ring buffer reader: %v", err)
		}
	}

	if a.access != nil {
		if err := a.access.tracer.CloseReader(); err != nil {
			log.Printf("Error closing access ring buffer reader: %v", err)
		}
	}

	if a.nvidia != nil {
		if err := a.nvidia.tracer.CloseReader(); err != nil {
			log.Printf("Error closing nvidia ring buffer reader: %v", err)
		}
	}

	if a.amd != nil {
		if err := a.amd.CloseReaders(); err != nil {
			log.Printf("Error closing kfd ring buffer reader: %v", err)
		}
	}
}

func (a *agent) processEvents(stopped <-chan struct{}) {
	queue := make(chan queueItem, a.config.QueueSize)
	readErrors := newRateLimitedLogger(errorLogInterval)

	enqueue := func(item queueItem) {
		select {
		case queue <- item:
		default:
			a.collector.IncEventsDropped(metrics.ReasonQueueFull)
		}
	}

	var worker, readers sync.WaitGroup

	events := a.newPipeline()
	worker.Go(func() {
		for item := range queue {
			events.handle(item)
		}
	})

	a.startReaders(stopped, &readers, readErrors, enqueue)

	holders, err := snapshotOpenDevices(a.allNodes(), a.debug)
	if err != nil {
		log.Printf("devices open at start not available: %v", err)
	}
	for _, holder := range holders {
		queue <- queueItem{open: holder, isOpen: true}
	}

	fmt.Println("Starting agent")

	if a.loader != nil {
		readEvents(stopped, a.loader.ReadEvent, readErrors, func(event loader.Event) {
			enqueue(queueItem{ioctl: event})
		})
	}

	<-stopped
	readers.Wait()
	close(queue)
	worker.Wait()
}

func (a *agent) newPipeline() *pipeline {
	p := &pipeline{
		devices:       a.nodes,
		driverNodes:   a.driverNodes,
		collector:     a.collector,
		containerInfo: a.containerInfo,
		lookupErrors:  newRateLimitedLogger(errorLogInterval),
		accessDenials: newRateLimitedLogger(errorLogInterval),
		accessMode:    a.policy.Mode(),
	}
	if a.access != nil {
		p.podInfo = a.access.syncer.PodInfo
	}

	return p
}

func (a *agent) startReaders(stopped <-chan struct{}, readers *sync.WaitGroup, readErrors *rateLimitedLogger,
	enqueue func(item queueItem)) {
	for _, tracer := range a.jobs {
		readers.Go(func() {
			readEvents(stopped, tracer.ReadEvent, readErrors, func(event jobtrace.Event) {
				enqueue(queueItem{job: event, isJob: true})
			})
		})
	}

	if a.access != nil {
		readers.Go(func() {
			readEvents(stopped, a.access.tracer.ReadEvent, readErrors, func(event lsm.Event) {
				enqueue(queueItem{access: event, isAccess: true})
			})
		})
	}

	if a.nvidia != nil {
		readers.Go(func() {
			readEvents(stopped, a.nvidia.tracer.ReadEvent, readErrors, func(event loader.Event) {
				enqueue(queueItem{ioctl: event})
			})
		})
	}

	if a.amd != nil {
		readers.Go(func() {
			for read := range a.amd.sources {
				readers.Go(func() {
					readEvents(stopped, read, readErrors, func(event loader.Event) {
						enqueue(queueItem{ioctl: event})
					})
				})
			}
		})
	}
}

func readEvents[E any](stopped <-chan struct{}, read func() (E, error), readErrors *rateLimitedLogger,
	handle func(event E)) {
	for {
		event, err := read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if err != nil {
			readErrors.Print(err)

			select {
			case <-stopped:
				return
			case <-time.After(readRetryDelay):
			}
			continue
		}

		handle(event)
	}
}
