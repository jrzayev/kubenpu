package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"github.com/jrzayev/kubenpu/pkg/vfio"
)

const (
	openYes     = "yes"
	openNo      = "no"
	openUnknown = "unknown"
)

type vfioSource interface {
	OpenFiles() ([]vfio.OpenFile, error)
	Mappings() ([]vfio.Mapping, error)
	Interrupts() ([]vfio.Interrupts, error)
}

type vfioUse struct {
	tgid   uint32
	device string
}

type vfioUsage struct {
	open     string
	channels map[string]uint64
}

type vfioRow struct {
	PID        uint32
	Comm       string
	Device     string
	Vendor     string
	Open       string
	Interrupts uint64
	DMA        memorySize
}

type vfioChannel struct {
	PID        uint32
	Comm       string
	Device     string
	Vector     string
	Interrupts uint64
}

type vfioTrace struct {
	tracer  *vfio.Tracer
	source  vfioSource
	calls   *traceAggregator
	vendors map[string]string
	usage   map[vfioUse]*vfioUsage
	memory  processMemory[uint32]
}

func vfioTraceDevices(devices []discovery.Device) []discovery.Device {
	return slices.DeleteFunc(slices.Clone(devices), func(d discovery.Device) bool {
		return !d.IsVfio() || hw.GetVendor(d) == nil
	})
}

func newVfioTrace(source vfioSource, calls *traceAggregator, devices []discovery.Device) *vfioTrace {
	t := &vfioTrace{
		source:  source,
		calls:   calls,
		vendors: make(map[string]string, len(devices)),
		usage:   make(map[vfioUse]*vfioUsage),
		memory:  make(processMemory[uint32]),
	}

	for _, d := range devices {
		name := hw.GetVendor(d).Name()
		t.vendors[d.PciAddress] = name
		for _, node := range d.Nodes {
			calls.addNode(node.Major, node.Minor, d.PciAddress, name)
		}
	}

	return t
}

func startVfioTrace(calls *traceAggregator, devices []discovery.Device, debug bool) (*vfioTrace, error) {
	tracer, err := vfio.New(debug)
	if err != nil {
		return nil, err
	}

	t := newVfioTrace(tracer, calls, devices)
	t.tracer = tracer

	for _, d := range devices {
		if err = tracer.AddDevice(d, hw.GetVendorID(t.vendors[d.PciAddress])); err != nil {
			return nil, errors.Join(err, tracer.Close())
		}
	}

	if err = tracer.Attach(); err != nil {
		return nil, errors.Join(err, tracer.Close())
	}

	err = tracer.Seed(func(groups []openfiles.Device) ([]openfiles.Holder, error) {
		return openfiles.Snapshot(groups, debug)
	})
	if err != nil {
		log.Printf("vfio: devices opened before trace started are not visible: %v", err)
	}

	return t, nil
}

func (t *vfioTrace) use(tgid uint32, device string) *vfioUsage {
	key := vfioUse{tgid: tgid, device: device}

	usage, ok := t.usage[key]
	if !ok {
		t.calls.comm(tgid)
		usage = &vfioUsage{open: openUnknown}
		t.usage[key] = usage
	}

	return usage
}

func (t *vfioTrace) read() error {
	files, err := t.source.OpenFiles()
	if err != nil {
		return err
	}

	mappings, err := t.source.Mappings()
	if err != nil {
		return err
	}

	interrupts, err := t.source.Interrupts()
	if err != nil {
		return err
	}

	t.readOpenFiles(files)
	t.readMemory(files, mappings)
	t.readInterrupts(interrupts)

	return nil
}

func (t *vfioTrace) readOpenFiles(files []vfio.OpenFile) {
	for _, usage := range t.usage {
		if usage.open == openYes {
			usage.open = openNo
		}
	}

	for _, file := range files {
		if device, ok := t.calls.nodes[nodeKey{major: file.Major, minor: file.Minor}]; ok {
			t.use(file.Process.TGID, device.address).open = openYes
		}
	}
}

func (t *vfioTrace) readMemory(files []vfio.OpenFile, mappings []vfio.Mapping) {
	current := make(map[uint32]memorySize, len(files))

	for _, file := range files {
		size, ok := current[file.Process.TGID]
		current[file.Process.TGID] = memorySize{known: !file.Seeded && (!ok || size.known)}
	}

	for _, mapping := range mappings {
		size, ok := current[mapping.Process.TGID]
		if !ok {
			continue
		}

		if size.known && !mapping.Seeded {
			size.bytes += mapping.Bytes
		} else {
			size = memorySize{}
		}
		current[mapping.Process.TGID] = size
	}

	t.memory.update(current)
}

func (t *vfioTrace) readInterrupts(interrupts []vfio.Interrupts) {
	counts := make(map[vfioUse]map[string]uint64)
	for _, entry := range interrupts {
		key := vfioUse{tgid: entry.Process.TGID, device: entry.PciAddress}
		if counts[key] == nil {
			counts[key] = make(map[string]uint64)
		}
		counts[key][entry.Vector] += entry.Count
	}

	for key, channels := range counts {
		t.use(key.tgid, key.device).channels = channels
	}
}

func (t *vfioTrace) rows() []vfioRow {
	rows := make([]vfioRow, 0, len(t.usage))
	for key, usage := range t.usage {
		var interrupts uint64
		for _, count := range usage.channels {
			interrupts += count
		}

		rows = append(rows, vfioRow{
			PID:        key.tgid,
			Comm:       t.calls.comm(key.tgid),
			Device:     key.device,
			Vendor:     t.vendors[key.device],
			Open:       usage.open,
			Interrupts: interrupts,
			DMA:        t.memory[key.tgid],
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].PID != rows[j].PID {
			return rows[i].PID < rows[j].PID
		}
		return rows[i].Device < rows[j].Device
	})

	return rows
}

func (t *vfioTrace) channels() []vfioChannel {
	var channels []vfioChannel
	for key, usage := range t.usage {
		for vector, count := range usage.channels {
			if count == 0 {
				continue
			}

			channels = append(channels, vfioChannel{
				PID:        key.tgid,
				Comm:       t.calls.comm(key.tgid),
				Device:     key.device,
				Vector:     vector,
				Interrupts: count,
			})
		}
	}

	slices.SortFunc(channels, func(a, b vfioChannel) int {
		return cmp.Or(
			cmp.Compare(a.PID, b.PID),
			cmp.Compare(a.Device, b.Device),
			cmp.Compare(len(a.Vector), len(b.Vector)),
			cmp.Compare(a.Vector, b.Vector),
		)
	})

	return channels
}

func printVfio(w io.Writer, rows []vfioRow, duration time.Duration) {
	if len(rows) == 0 {
		_, _ = fmt.Fprintf(w, "no process used a VFIO device in %s\n", duration)
		return
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PID\tCOMM\tDEVICE\tVENDOR\tOPEN\tINTERRUPTS\tPROCESS DMA BYTES")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%d\t%s\n",
			r.PID, r.Comm, r.Device, r.Vendor, r.Open, r.Interrupts, r.DMA)
	}
	_ = tw.Flush()
}

func printVfioChannels(w io.Writer, channels []vfioChannel) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PID\tCOMM\tDEVICE\tCHANNEL\tINTERRUPTS")
	for _, c := range channels {
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\n", c.PID, c.Comm, c.Device, c.Vector, c.Interrupts)
	}
	_ = tw.Flush()
}
