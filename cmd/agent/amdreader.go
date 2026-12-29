package main

import (
	"log"

	"github.com/jrzayev/kubenpu/pkg/kfd"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/podmap"
)

const unknownPodRounds = 2

type amdReader struct {
	collector     *metrics.Collector
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)
	containers    map[uint64]metrics.Container
	errors        *rateLimitedLogger
	lastError     string
}

func newAmdReader(collector *metrics.Collector,
	containerInfo func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error)) *amdReader {
	return &amdReader{
		collector:     collector,
		containerInfo: containerInfo,
		errors:        newRateLimitedLogger(errorLogInterval),
	}
}

func (r *amdReader) report(processes []kfd.Process, gpus kfd.GPUs) {
	memory := make(map[metrics.Target]kfd.Sample)
	busy := make(map[metrics.Target]kfd.Sample)
	containers := make(map[uint64]metrics.Container, len(processes))

	for _, process := range processes {
		if !process.Known {
			if process.Rounds == unknownPodRounds {
				log.Printf("kfd: GPU memory of process %d is unknown: it has not called the driver since the agent started",
					process.TGID)
			}
			continue
		}

		container, ok := r.containers[process.Directory]
		if !ok {
			container, ok = findContainer(r.containerInfo, process.CgroupID, process.TGID, r.errors)
		}
		if !ok {
			continue
		}
		containers[process.Directory] = container

		add := func(samples map[metrics.Target]kfd.Sample, values map[uint32]kfd.Sample) {
			for gpu, sample := range values {
				kfd.AddSample(samples, metrics.Target{
					Container: container,
					Device:    gpus.Address(gpu),
					Vendor:    amdgpuVendor,
				}, sample)
			}
		}
		add(memory, process.Usage.Memory)
		add(busy, process.Usage.Busy)
	}

	r.containers = containers

	total := make(map[metrics.GPU]uint64, len(gpus.ComputeUnits))
	for address, units := range gpus.ComputeUnits {
		total[metrics.GPU{Device: address, Vendor: amdgpuVendor}] = units
	}

	r.collector.SetGPUMemory(amdgpuVendor, knownValues(memory))
	r.collector.SetComputeUnits(knownValues(busy), total)
}

func (r *amdReader) logTopology(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}

	if text != "" && text != r.lastError {
		log.Printf("kfd: number of compute units and, with several GPUs, their PCI addresses are not available: %s", text)
	}
	r.lastError = text
}

func knownValues(samples map[metrics.Target]kfd.Sample) map[metrics.Target]uint64 {
	values := make(map[metrics.Target]uint64, len(samples))
	for target, sample := range samples {
		if sample.Err == nil {
			values[target] = sample.Value
		}
	}

	return values
}
