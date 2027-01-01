package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/nvidia"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

const nvidiaVendor = "nvidia"

type gpuMemoryRow struct {
	PID    uint32
	Comm   string
	Memory memorySize
}

type nvidiaTrace struct {
	tracer *nvidia.Tracer
	calls  *traceAggregator
	memory processMemory[uint32]
}

func nvidiaTraceDevices(devices []discovery.Device) []discovery.Device {
	return slices.DeleteFunc(slices.Clone(devices), func(d discovery.Device) bool { return !d.IsNvidia() })
}

func startNvidiaTrace(calls *traceAggregator, callers *loader.Callers, debug bool) (*nvidiaTrace, error) {
	t := &nvidiaTrace{calls: calls, memory: make(processMemory[uint32])}

	tracer, err := nvidia.New(nvidia.Options{
		ModulePath: modulePath,
		Debug:      debug,
		KprobeOnly: true,
		Callers:    callers,
		Changed:    t.addNodes,
		Snapshot:   func() ([]openfiles.Holder, error) { return t.snapshot(debug) },
	})
	if err != nil {
		return nil, err
	}

	err = tracer.Update(time.Now())
	if !tracer.Traced() {
		return nil, errors.Join(errors.New("no hooks attached"), err, tracer.Close())
	}
	if err != nil {
		log.Printf("nvidia: %v", err)
	}
	t.tracer = tracer

	return t, nil
}

func (t *nvidiaTrace) addNodes() {
	shared, err := discovery.NvidiaSharedNodes(discoveryPaths.ProcDevicesPath)
	if err != nil {
		log.Printf("nvidia: %v", err)
	}
	for name, node := range shared {
		t.calls.addNode(node.Major, node.Minor, name, nvidiaVendor)
	}

	devices, err := discovery.DiscoverNvidia(discoveryPaths)
	if err != nil {
		log.Printf("nvidia: %v", err)
	}
	for _, device := range devices {
		for _, node := range device.Nodes {
			if node.Major == discovery.NvidiaMajor {
				t.calls.addNode(node.Major, node.Minor, device.PciAddress, nvidiaVendor)
			}
		}
	}
}

func (t *nvidiaTrace) snapshot(debug bool) ([]openfiles.Holder, error) {
	var nodes []openfiles.Device
	for node := range t.calls.nodes {
		if node.major == discovery.NvidiaMajor {
			nodes = append(nodes, openfiles.Device{Major: node.major, Minor: node.minor})
		}
	}

	return openfiles.Snapshot(nodes, debug)
}

func (t *nvidiaTrace) read(now time.Time) error {
	if err := t.tracer.Update(now); err != nil {
		log.Printf("nvidia: %v", err)
	}

	memory, err := t.tracer.Memory()
	if err != nil && !errors.Is(err, nvidia.ErrMemoryNotTracked) {
		return err
	}
	t.readMemory(memory)

	return nil
}

func (t *nvidiaTrace) readMemory(memory nvidia.Memory) {
	known := nvidia.Allocated(memory, func(process nvidia.Process) (uint32, bool) { return process.TGID, true })

	current := make(map[uint32]memorySize, len(memory.Processes))
	for process := range memory.Processes {
		t.calls.comm(process.TGID)

		bytes, ok := known[process.TGID]
		current[process.TGID] = memorySize{bytes: bytes, known: ok}
	}
	t.memory.update(current)
}

func (t *nvidiaTrace) rows() []gpuMemoryRow {
	sizes := make(map[uint32]memorySize, len(t.memory))
	for _, call := range t.calls.rows() {
		if call.Vendor == nvidiaVendor && !call.Drm {
			sizes[call.PID] = t.memory[call.PID]
		}
	}
	for tgid, size := range t.memory {
		sizes[tgid] = size
	}

	rows := make([]gpuMemoryRow, 0, len(sizes))
	for tgid, size := range sizes {
		rows = append(rows, gpuMemoryRow{PID: tgid, Comm: t.calls.comm(tgid), Memory: size})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].PID < rows[j].PID })

	return rows
}

func printGPUMemory(w io.Writer, rows []gpuMemoryRow) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PID\tCOMM\tVENDOR\tGPU MEMORY BYTES")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", r.PID, r.Comm, nvidiaVendor, r.Memory)
	}
	_ = tw.Flush()
}
