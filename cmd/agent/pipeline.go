package main

import (
	"errors"
	"fmt"
	"math"
	"path"
	"syscall"
	"time"

	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/jobtrace"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/lsm"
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
	ioctl    loader.Event
	job      jobtrace.Event
	open     openfiles.Holder
	access   lsm.Event
	isJob    bool
	isOpen   bool
	isAccess bool
}

type pipeline struct {
	devices       map[deviceNode]deviceMeta
	driverNodes   []*driverNodes
	collector     *metrics.Collector
	callerInfo    func(cgroupID uint64, tgid, commHash uint32) (podmap.ContainerInfo, error)
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	podInfo       func(cgroupID uint64) (podmap.ContainerInfo, bool)
	lookupErrors  *rateLimitedLogger
	accessDenials *rateLimitedLogger
	accessMode    string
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

	if item.isAccess {
		p.handleAccess(item.access)
		return
	}

	p.handleIoctl(item.ioctl)
}

func (p *pipeline) device(node deviceNode) (deviceMeta, bool) {
	for _, nodes := range p.driverNodes {
		if device, ok := nodes.get(node); ok {
			return device, true
		}
	}

	device, ok := p.devices[node]
	return device, ok
}

func (p *pipeline) handleIoctl(event loader.Event) {
	target, ok := p.resolve(deviceNode{major: uint32(event.Major),
		minor: event.Minor}, event.CgroupID, event.TGID, event.CommHash)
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
	target, ok := p.resolve(deviceNode{major: event.Major, minor: event.Minor}, event.CgroupID, event.TGID, 0)
	if !ok {
		return
	}

	p.collector.RecordJob(target, durationFromNs(event.DurationNs))
}

func (p *pipeline) handleOpen(holder openfiles.Holder) {
	device, ok := p.device(deviceNode{major: holder.Major, minor: holder.Minor})
	if !ok {
		return
	}

	container, ok := findContainer(p.containerInfo, holder.CgroupID, holder.TGID, p.lookupErrors)
	if !ok {
		return
	}

	p.collector.RecordOpenAtStart(metrics.Target{
		Container: container,
		Device:    device.pciAddress,
		Vendor:    device.vendor,
	})
}

func (p *pipeline) handleAccess(event lsm.Event) {
	target, ok := p.resolveAccess(event)
	p.accessDenials.Print(accessDenial(event, target, ok, p.accessMode))
	if !ok {
		return
	}

	p.collector.RecordAccessDenied(target)
}

func (p *pipeline) resolveAccess(event lsm.Event) (metrics.Target, bool) {
	node := deviceNode{major: event.Major, minor: event.Minor}

	device, isDevice := p.device(node)
	pod, isPod := p.podInfo(event.PodCgroupID)
	if !isDevice || !isPod {
		return p.resolve(node, event.CgroupID, event.TGID, 0)
	}

	info, err := p.containerInfo(event.CgroupID, event.TGID)
	if err != nil {
		if dropReason(err) == metrics.ReasonLookupError {
			p.lookupErrors.Print(err)
		}
		info = pod
	}

	return metrics.Target{
		Container: metricsContainer(info),
		Device:    device.pciAddress,
		Vendor:    device.vendor,
	}, true
}

func accessDenial(event lsm.Event, target metrics.Target, resolved bool, mode string) error {
	action := "denied"
	if mode == lsm.ModeAudit {
		action = "would deny"
	}

	if !resolved {
		return fmt.Errorf("lsm: %s open of device %d:%d by cgroup %d: tgid=%d known=%t mode=%s",
			action, event.Major, event.Minor, event.CgroupID, event.TGID, event.Known, mode)
	}

	return fmt.Errorf("lsm: %s open of device %s (%s) by %s: tgid=%d known=%t mode=%s",
		action, target.Device, target.Vendor,
		path.Join(target.Container.Namespace, target.Container.Pod, target.Container.Name),
		event.TGID, event.Known, mode)
}

func (p *pipeline) resolve(node deviceNode, cgroupID uint64, tgid, commHash uint32) (metrics.Target, bool) {
	device, ok := p.device(node)
	if !ok {
		p.collector.IncEventsDropped(metrics.ReasonDeviceUnknown)
		return metrics.Target{}, false
	}

	info, err := p.callerInfo(cgroupID, tgid, commHash)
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

func findContainer(containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error),
	cgroupID uint64, tgid uint32, lookupErrors *rateLimitedLogger) (metrics.Container, bool) {
	info, err := containerInfo(cgroupID, tgid)
	if err != nil {
		if dropReason(err) == metrics.ReasonLookupError {
			lookupErrors.Print(err)
		}
		return metrics.Container{}, false
	}

	return metricsContainer(info), true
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
