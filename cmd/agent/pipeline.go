package main

import (
	"errors"
	"math"
	"syscall"
	"time"

	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/jobtrace"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"github.com/jrzayev/kubenpu/pkg/podmap"
	"golang.org/x/sys/unix"
)

const errnoOther = "other"

var kernelErrnos = map[int32]string{
	512: "ERESTARTSYS",
	513: "ERESTARTNOINTR",
	514: "ERESTARTNOHAND",
	516: "ERESTART_RESTARTBLOCK",
}

type queueItem struct {
	ioctl  loader.Event
	job    jobtrace.Event
	open   openfiles.Holder
	isJob  bool
	isOpen bool
}

type pipeline struct {
	devices       map[deviceNode]deviceMeta
	collector     *metrics.Collector
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	lookupErrors  *rateLimitedLogger
}

func (p *pipeline) handle(item queueItem) {
	if item.isJob {
		p.handleJob(item.job)
		return
	}

	if item.isOpen {
		p.handleOpen(item.open)
		return
	}

	p.handleIoctl(item.ioctl)
}

func (p *pipeline) handleIoctl(event loader.Event) {
	target, ok := p.resolve(deviceNode{major: uint32(event.Major),
		minor: event.Minor}, event.CgroupID, event.TGID)
	if !ok {
		return
	}

	call := metrics.IoctlCall{
		Kind:       hw.Kind(event.Kind).String(),
		Errno:      errnoName(event.Ret),
		Duration:   durationFromNs(event.DurationNs),
		AllocBytes: event.AllocBytes,
	}

	if hw.Kind(event.Kind) == hw.KindSubmit && event.Ret >= 0 {
		call.SubmitTAI = event.Timestamp
	}

	p.collector.RecordIoctl(target, call)
}

func (p *pipeline) handleJob(event jobtrace.Event) {
	target, ok := p.resolve(deviceNode{major: event.Major, minor: event.Minor}, event.CgroupID, event.TGID)
	if !ok {
		return
	}

	p.collector.RecordJob(target, durationFromNs(event.DurationNs))
}

func (p *pipeline) handleOpen(holder openfiles.Holder) {
	device, ok := p.devices[deviceNode{major: holder.Major, minor: holder.Minor}]
	if !ok {
		return
	}

	info, err := p.containerInfo(holder.CgroupID, holder.TGID)
	if err != nil {
		if dropReason(err) == metrics.ReasonLookupError {
			p.lookupErrors.Print(err)
		}
		return
	}

	p.collector.RecordOpenAtStart(metrics.Target{
		Container: metricsContainer(info),
		Device:    device.pciAddress,
		Vendor:    device.vendor,
	})
}

func (p *pipeline) resolve(node deviceNode, cgroupID uint64, tgid uint32) (metrics.Target, bool) {
	device, ok := p.devices[node]
	if !ok {
		p.collector.IncEventsDropped(metrics.ReasonDeviceUnknown)
		return metrics.Target{}, false
	}

	info, err := p.containerInfo(cgroupID, tgid)
	if err != nil {
		reason := dropReason(err)
		p.collector.IncEventsDropped(reason)
		if reason == metrics.ReasonLookupError {
			p.lookupErrors.Print(err)
		}
		return metrics.Target{}, false
	}

	return metrics.Target{
		Container: metricsContainer(info),
		Device:    device.pciAddress,
		Vendor:    device.vendor,
	}, true
}

func dropReason(err error) string {
	switch {
	case errors.Is(err, podmap.ErrNotPod):
		return metrics.ReasonNotPod
	case errors.Is(err, podmap.ErrNotIndexed):
		return metrics.ReasonNotIndexed
	case errors.Is(err, podmap.ErrContainerNotFound):
		return metrics.ReasonContainerNotFound
	}
	return metrics.ReasonLookupError
}

func metricsContainer(info podmap.ContainerInfo) metrics.Container {
	return metrics.Container{
		Namespace: info.Namespace,
		Pod:       info.PodName,
		Name:      info.ContainerName,
	}
}

func errnoName(ret int32) string {
	if ret >= 0 {
		return ""
	}

	if name, ok := kernelErrnos[-ret]; ok {
		return name
	}

	if name := unix.ErrnoName(syscall.Errno(-ret)); name != "" {
		return name
	}

	return errnoOther
}

func sumSources(sources []func() (uint64, error)) func() (uint64, error) {
	return func() (uint64, error) {
		var total uint64

		for _, source := range sources {
			value, err := source()
			if err != nil {
				return 0, err
			}
			total += value
		}

		return total, nil
	}
}

func durationFromNs(ns uint64) time.Duration {
	if ns > math.MaxInt64 {
		return math.MaxInt64
	}

	return time.Duration(ns)
}

func taiOffset() (time.Duration, error) {
	var tai, realtime unix.Timespec

	if err := unix.ClockGettime(unix.CLOCK_TAI, &tai); err != nil {
		return 0, err
	}

	if err := unix.ClockGettime(unix.CLOCK_REALTIME, &realtime); err != nil {
		return 0, err
	}

	return time.Duration(tai.Nano() - realtime.Nano()).Round(time.Second), nil
}
