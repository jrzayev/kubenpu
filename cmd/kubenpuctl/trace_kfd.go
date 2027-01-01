package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/kfd"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

type gpuProcess struct {
	tgid uint32
	gpu  string
}

type kfdUsageRow struct {
	PID    uint32
	Comm   string
	GPU    string
	Memory memorySize
	Busy   memorySize
}

type kfdTrace struct {
	tracer    *kfd.Tracer
	calls     *traceAggregator
	addresses []string
	memory    processMemory[gpuProcess]
	busy      processMemory[gpuProcess]
	lastError string
}

func startKfdTrace(calls *traceAggregator, callers *loader.Callers, addresses []string, debug bool) (*kfdTrace, error) {
	t := newKfdTrace(calls, addresses)

	tracer, err := kfd.New(kfd.Options{
		Path:       discoveryPaths.SysfsKfdPath,
		ModulePath: modulePath,
		Debug:      debug,
		KprobeOnly: true,
		Callers:    callers,
		Changed:    t.addNodes,
		Snapshot:   func() ([]openfiles.Holder, error) { return nil, nil },
	})
	if err != nil {
		return nil, err
	}

	err = tracer.Update(time.Now())
	if !tracer.Traced() {
		return nil, errors.Join(errors.New("no hooks attached"), err, tracer.Close())
	}
	if err != nil {
		log.Printf("kfd: %v", err)
	}
	t.tracer = tracer

	return t, nil
}

func newKfdTrace(calls *traceAggregator, addresses []string) *kfdTrace {
	return &kfdTrace{
		calls:     calls,
		addresses: addresses,
		memory:    make(processMemory[gpuProcess]),
		busy:      make(processMemory[gpuProcess]),
	}
}

func (t *kfdTrace) addNodes() {
	for _, device := range kfdDevices(discoveryPaths) {
		for _, node := range device.Nodes {
			t.calls.addNode(node.Major, node.Minor, device.PciAddress, amdgpuVendor)
		}
	}
}

func (t *kfdTrace) read(now time.Time) error {
	if err := t.tracer.Update(now); err != nil {
		log.Printf("kfd: %v", err)
	}
	if !kfd.DriverLoaded(discoveryPaths.SysfsKfdPath) {
		t.update(nil, kfd.GPUs{})
		return nil
	}

	processes, err := kfd.ReadUsage(discoveryPaths.SysfsKfdPath)
	if err != nil {
		return err
	}

	gpus, err := kfd.ReadGPUs(discoveryPaths.SysfsKfdPath, t.addresses)
	if err != nil && err.Error() != t.lastError {
		t.lastError = err.Error()
		log.Printf("kfd: %v", err)
	}
	t.update(processes, gpus)

	return nil
}

func (t *kfdTrace) update(processes map[uint32]kfd.Usage, gpus kfd.GPUs) {
	memory := make(map[gpuProcess]kfd.Sample)
	busy := make(map[gpuProcess]kfd.Sample)

	for tgid, usage := range processes {
		t.calls.comm(tgid)

		for gpu, sample := range usage.Memory {
			kfd.AddSample(memory, gpuProcess{tgid: tgid, gpu: gpus.Address(gpu)}, sample)
		}
		for gpu, sample := range usage.Busy {
			kfd.AddSample(busy, gpuProcess{tgid: tgid, gpu: gpus.Address(gpu)}, sample)
		}
	}

	t.memory.update(sampleSizes(memory))
	t.busy.update(sampleSizes(busy))
}

func sampleSizes(samples map[gpuProcess]kfd.Sample) map[gpuProcess]memorySize {
	sizes := make(map[gpuProcess]memorySize, len(samples))
	for process, sample := range samples {
		sizes[process] = memorySize{bytes: sample.Value, known: sample.Err == nil}
	}

	return sizes
}

func (t *kfdTrace) rows() []kfdUsageRow {
	processes := make(map[gpuProcess]struct{})
	read := make(map[uint32]struct{})
	for _, sizes := range []processMemory[gpuProcess]{t.memory, t.busy} {
		for process := range maps.Keys(sizes) {
			processes[process] = struct{}{}
			read[process.tgid] = struct{}{}
		}
	}

	for _, call := range t.calls.rows() {
		if _, ok := read[call.PID]; !ok && call.Device == discovery.Kfd {
			processes[gpuProcess{tgid: call.PID}] = struct{}{}
		}
	}

	rows := make([]kfdUsageRow, 0, len(processes))
	for process := range processes {
		rows = append(rows, kfdUsageRow{
			PID:    process.tgid,
			Comm:   t.calls.comm(process.tgid),
			GPU:    process.gpu,
			Memory: t.memory[process],
			Busy:   t.busy[process],
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].PID != rows[j].PID {
			return rows[i].PID < rows[j].PID
		}
		return rows[i].GPU < rows[j].GPU
	})

	return rows
}

func printKfdUsage(w io.Writer, rows []kfdUsageRow) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PID\tCOMM\tVENDOR\tGPU\tGPU MEMORY BYTES\tBUSY COMPUTE UNITS")
	for _, r := range rows {
		gpu := r.GPU
		if gpu == "" {
			gpu = "-"
		}
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", r.PID, r.Comm, amdgpuVendor, gpu, r.Memory, r.Busy)
	}
	_ = tw.Flush()
}
