package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/podmap"
	"github.com/jrzayev/kubenpu/pkg/vfio"
)

const (
	tpuAddress  = "0000:00:04.0"
	vfioAddress = "0000:00:05.0"

	vfioMajor  = 240
	testVector = "37"
)

type fakeVfioSource struct {
	files      []vfio.OpenFile
	mappings   []vfio.Mapping
	interrupts []vfio.Interrupts
	busy       bool
	err        error
	deleteErr  error
}

func (f *fakeVfioSource) OpenFiles() ([]vfio.OpenFile, error) {
	return f.files, nil
}

func (f *fakeVfioSource) Mappings() ([]vfio.Mapping, error) {
	return f.mappings, nil
}

func (f *fakeVfioSource) Interrupts() ([]vfio.Interrupts, error) {
	return slices.Clone(f.interrupts), f.err
}

func (f *fakeVfioSource) DeleteInterrupts(interrupts vfio.Interrupts) (bool, error) {
	if f.deleteErr != nil || f.busy {
		return false, f.deleteErr
	}

	before := len(f.interrupts)
	f.interrupts = slices.DeleteFunc(f.interrupts, func(i vfio.Interrupts) bool { return i.ID == interrupts.ID })
	return len(f.interrupts) < before, nil
}

type fakeContainers struct {
	infos map[vfio.Process]podmap.ContainerInfo
	err   error
	calls int
}

func (f *fakeContainers) Info(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error) {
	f.calls++

	info, ok := f.infos[vfio.Process{CgroupID: cgroupID, TGID: tgid}]
	if !ok {
		return podmap.ContainerInfo{}, f.err
	}

	return info, nil
}

type vfioReaderTest struct {
	t          *testing.T
	source     *fakeVfioSource
	containers *fakeContainers
	collector  *metrics.Collector
	reader     *vfioReader
	now        time.Time
}

func newVfioReaderTest(t *testing.T) *vfioReaderTest {
	t.Helper()

	var devices []statsDevice
	nodes := make(map[deviceNode]deviceMeta)
	for i, device := range []discovery.Device{
		{DriverName: "vfio-pci", PciID: "1ae0:0063", PciAddress: tpuAddress},
		{DriverName: "vfio-pci", PciID: "1234:11e8", PciAddress: vfioAddress},
	} {
		vendor := hw.GetVendor(device)
		if vendor == nil {
			t.Fatalf("GetVendor(%s) = nil", device.PciID)
		}
		devices = append(devices, statsDevice{device: device, vendor: vendor})
		nodes[deviceNode{major: vfioMajor, minor: uint32(i)}] = deviceMeta{
			pciAddress: device.PciAddress,
			vendor:     vendor.Name(),
		}
	}

	rt := &vfioReaderTest{
		t:      t,
		source: &fakeVfioSource{},
		containers: &fakeContainers{
			infos: make(map[vfio.Process]podmap.ContainerInfo),
			err:   podmap.ErrNotIndexed,
		},
		collector: metrics.NewCollector(),
		now:       time.Unix(1000, 0),
	}
	rt.reader = newVfioReader(rt.source, devices, nodes, rt.collector, rt.containers.Info)

	return rt
}

func (rt *vfioReaderTest) addProcess(tgid uint32, pod string) vfio.Process {
	process := vfio.Process{CgroupID: uint64(tgid) + 1000, TGID: tgid}
	if pod != "" {
		rt.containers.infos[process] = podmap.ContainerInfo{Namespace: "ns", PodName: pod, ContainerName: "app"}
	}

	return process
}

func (rt *vfioReaderTest) read(after time.Duration) map[string]float64 {
	rt.t.Helper()

	rt.now = rt.now.Add(after)
	if err := rt.reader.Read(rt.now); err != nil {
		rt.t.Fatalf("Read() error = %v", err)
	}

	return gatherValues(rt.t, rt.collector)
}

func (rt *vfioReaderTest) want(got map[string]float64, want map[string]float64) {
	rt.t.Helper()

	vfioMetrics := maps.Clone(got)
	maps.DeleteFunc(vfioMetrics, func(name string, _ float64) bool {
		return !strings.HasPrefix(name, "kubenpu_device_open{") && !strings.HasPrefix(name, "kubenpu_dma_") &&
			!strings.HasPrefix(name, "kubenpu_interrupts_")
	})

	if !maps.Equal(vfioMetrics, want) {
		rt.t.Errorf("metrics = %v, want %v", vfioMetrics, want)
	}
}

func deviceLabels(pod, device, vendor string) string {
	return fmt.Sprintf("{container=app,device=%s,namespace=ns,pod=%s,vendor=%s}", device, pod, vendor)
}

func interruptsName(pod, device, vector, vendor string) string {
	return fmt.Sprintf("kubenpu_interrupts_total{container=app,device=%s,namespace=ns,pod=%s,vector=%s,vendor=%s}",
		device, pod, vector, vendor)
}

func dmaLabels(pod, vendor string) string {
	return fmt.Sprintf("{container=app,namespace=ns,pod=%s,vendor=%s}", pod, vendor)
}

func interruptsOf(process vfio.Process, eventfd, count uint64) vfio.Interrupts {
	return vfio.Interrupts{
		ID:         vfio.InterruptID{Eventfd: eventfd, RegisteredNs: eventfd, Irq: 60},
		Process:    process,
		PciAddress: tpuAddress,
		Vector:     testVector,
		Count:      count,
	}
}

func interruptNumberOf(process vfio.Process, irq uint32, count uint64) vfio.Interrupts {
	return vfio.Interrupts{
		ID:         vfio.InterruptID{Irq: irq},
		Process:    process,
		PciAddress: tpuAddress,
		Vector:     testVector,
		Count:      count,
	}
}

func droppedBy(got map[string]float64, reason string) float64 {
	return got["kubenpu_events_dropped_total{reason="+reason+"}"]
}

func TestVfioReaderDelta(t *testing.T) {
	rt := newVfioReaderTest(t)
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(rt.addProcess(1, "pod"), 1, 10)}
	name := interruptsName("pod", tpuAddress, testVector, "tpu")

	rt.want(rt.read(0), map[string]float64{name: 10})
	rt.want(rt.read(time.Second), map[string]float64{name: 10})

	rt.source.interrupts[0].Count = 25
	rt.want(rt.read(time.Second), map[string]float64{name: 25})

	if rt.containers.calls != 1 {
		t.Errorf("container looked up %d times, want 1", rt.containers.calls)
	}
}

func TestVfioReaderProcessExit(t *testing.T) {
	rt := newVfioReaderTest(t)
	process := rt.addProcess(1, "pod")
	rt.source.files = []vfio.OpenFile{{Process: process, Major: vfioMajor}}
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(process, 1, 10)}
	name := interruptsName("pod", tpuAddress, testVector, "tpu")

	rt.want(rt.read(0), map[string]float64{
		"kubenpu_device_open" + deviceLabels("pod", tpuAddress, "tpu"): 1,
		name: 10,
	})

	rt.source.files = nil
	rt.source.interrupts[0].Count = 17
	rt.source.interrupts[0].Final = true
	delete(rt.containers.infos, process)
	rt.want(rt.read(time.Second), map[string]float64{name: 17})

	rt.read(vfioRetention - time.Second)
	if len(rt.source.interrupts) != 1 {
		t.Error("kernel entry deleted before the retention time")
	}

	rt.source.busy = true
	rt.want(rt.read(time.Second), map[string]float64{name: 17})

	rt.source.busy = false
	rt.want(rt.read(time.Second), map[string]float64{name: 17})
	if len(rt.source.interrupts) != 0 {
		t.Error("kernel entry of a dead process is not deleted")
	}

	got := rt.read(vfioRetention)
	rt.want(got, map[string]float64{name: 17})
	if len(rt.reader.counts) != 0 || len(rt.reader.processes) != 0 {
		t.Errorf("reader keeps %d counts and %d processes, want none", len(rt.reader.counts), len(rt.reader.processes))
	}
	if dropped := droppedBy(got, metrics.ReasonNotIndexed); dropped != 0 {
		t.Errorf("dropped events = %v, want 0", dropped)
	}
}

func TestVfioReaderKeepsActiveEntry(t *testing.T) {
	rt := newVfioReaderTest(t)
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(rt.addProcess(1, "pod"), 1, 10)}

	rt.read(0)
	rt.read(10 * vfioRetention)

	if len(rt.source.interrupts) != 1 {
		t.Error("kernel entry of an idle device is deleted")
	}
}

func TestVfioReaderNameResolvedLater(t *testing.T) {
	rt := newVfioReaderTest(t)
	process := rt.addProcess(1, "")
	rt.source.files = []vfio.OpenFile{{Process: process, Major: vfioMajor}}
	rt.source.mappings = []vfio.Mapping{{Process: process, VendorID: hw.GetVendorID("tpu"), Bytes: 4096}}
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(process, 1, 10), interruptsOf(process, 2, 1)}

	rt.want(rt.read(0), map[string]float64{})
	if rt.containers.calls != 1 {
		t.Errorf("container looked up %d times in one read, want 1", rt.containers.calls)
	}

	rt.source.interrupts[0].Count = 15
	rt.want(rt.read(time.Second), map[string]float64{})

	rt.addProcess(1, "pod")
	rt.source.interrupts[0].Count = 20
	rt.want(rt.read(time.Second), map[string]float64{
		"kubenpu_device_open" + deviceLabels("pod", tpuAddress, "tpu"): 1,
		"kubenpu_dma_mapped_bytes" + dmaLabels("pod", "tpu"):           4096,
		interruptsName("pod", tpuAddress, testVector, "tpu"):           21,
	})
}

func TestVfioReaderNameNeverResolved(t *testing.T) {
	rt := newVfioReaderTest(t)
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(rt.addProcess(1, ""), 1, 10)}
	rt.source.interrupts[0].Final = true

	if dropped := droppedBy(rt.read(0), metrics.ReasonNotIndexed); dropped != 0 {
		t.Errorf("dropped events = %v before the retention time, want 0", dropped)
	}

	got := rt.read(vfioRetention)
	rt.want(got, map[string]float64{})
	if dropped := droppedBy(got, metrics.ReasonNotIndexed); dropped != 1 {
		t.Errorf("dropped events = %v, want 1", dropped)
	}
	if len(rt.source.interrupts) != 0 {
		t.Error("kernel entry without a name is not deleted")
	}
}

func TestVfioReaderNotPod(t *testing.T) {
	rt := newVfioReaderTest(t)
	rt.containers.err = podmap.ErrNotPod
	process := rt.addProcess(1, "")
	rt.source.files = []vfio.OpenFile{{Process: process, Major: vfioMajor}}
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(process, 1, 10)}

	rt.read(0)
	rt.source.interrupts[0].Count = 20
	rt.source.interrupts[0].Final = true
	rt.read(time.Second)

	got := rt.read(vfioRetention)
	rt.want(got, map[string]float64{})
	if rt.containers.calls != 1 {
		t.Errorf("container looked up %d times, want 1", rt.containers.calls)
	}
	if dropped := droppedBy(got, metrics.ReasonNotPod); dropped != 1 {
		t.Errorf("dropped events = %v, want 1", dropped)
	}
	if len(rt.source.interrupts) != 0 {
		t.Error("kernel entry of a process outside pods is not deleted")
	}
}

func TestVfioReaderPrunedPod(t *testing.T) {
	rt := newVfioReaderTest(t)
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(rt.addProcess(1, "pod"), 1, 10)}
	rt.read(0)

	noContainers := func() (map[podmap.ContainerInfo]struct{}, error) {
		return nil, nil
	}
	for _, at := range []time.Time{rt.now, rt.now.Add(seriesRetention)} {
		if err := pruneOnce(rt.collector, noContainers, at); err != nil {
			t.Fatalf("pruneOnce() error = %v", err)
		}
	}

	rt.want(gatherValues(t, rt.collector), map[string]float64{})
	rt.want(rt.read(time.Second), map[string]float64{})
}

func TestVfioReaderTwoProcessesInOnePod(t *testing.T) {
	rt := newVfioReaderTest(t)
	first, second := rt.addProcess(1, "pod"), rt.addProcess(2, "pod")
	tpu, other := hw.GetVendorID("tpu"), hw.GetVendorID("vfio")

	rt.source.files = []vfio.OpenFile{
		{Process: first, Major: vfioMajor},
		{Process: second, Major: vfioMajor},
		{Process: second, Major: vfioMajor, Minor: 1},
		{Process: second, Major: vfioMajor, Minor: 9},
	}
	rt.source.mappings = []vfio.Mapping{
		{Process: first, VendorID: tpu, Bytes: 100},
		{Process: second, VendorID: tpu, Bytes: 20},
		{Process: vfio.Process{CgroupID: first.CgroupID, TGID: second.TGID}, VendorID: other, Bytes: 3},
	}
	rt.addProcess(2, "pod")
	rt.containers.infos[vfio.Process{CgroupID: first.CgroupID, TGID: second.TGID}] = rt.containers.infos[first]
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(first, 1, 10), interruptsOf(second, 2, 5), interruptsOf(second, 3, 7)}
	rt.source.interrupts[2].PciAddress = vfioAddress

	open := map[string]float64{
		"kubenpu_device_open" + deviceLabels("pod", tpuAddress, "tpu"):   2,
		"kubenpu_device_open" + deviceLabels("pod", vfioAddress, "vfio"): 1,
		"kubenpu_dma_mapped_bytes" + dmaLabels("pod", "tpu"):             120,
		"kubenpu_dma_mapped_bytes" + dmaLabels("pod", "vfio"):            3,
	}
	counters := map[string]float64{
		interruptsName("pod", tpuAddress, testVector, "tpu"):   15,
		interruptsName("pod", vfioAddress, testVector, "vfio"): 7,
	}
	all := maps.Clone(open)
	maps.Copy(all, counters)
	rt.want(rt.read(0), all)

	rt.source.files = rt.source.files[:1]
	rt.want(rt.read(time.Second), map[string]float64{
		"kubenpu_device_open" + deviceLabels("pod", tpuAddress, "tpu"): 1,
		"kubenpu_dma_mapped_bytes" + dmaLabels("pod", "tpu"):           100,
		interruptsName("pod", tpuAddress, testVector, "tpu"):           15,
		interruptsName("pod", vfioAddress, testVector, "vfio"):         7,
	})

	rt.source.files = nil
	rt.source.mappings = nil
	rt.want(rt.read(time.Second), counters)
}

func TestVfioReaderInterruptNumbers(t *testing.T) {
	rt := newVfioReaderTest(t)
	process := rt.addProcess(1, "pod")
	rt.source.interrupts = []vfio.Interrupts{interruptNumberOf(process, 50, 0), interruptNumberOf(process, 51, 10)}
	name := interruptsName("pod", tpuAddress, testVector, "tpu")

	rt.want(rt.read(0), map[string]float64{name: 10})

	rt.source.interrupts[0].Count = 5
	rt.want(rt.read(time.Second), map[string]float64{name: 15})

	rt.source.interrupts = append(rt.source.interrupts, interruptsOf(process, 1, 7))
	rt.want(rt.read(time.Second), map[string]float64{name: 22})

	rt.source.interrupts[0].Count = 6
	rt.source.interrupts[0].Final = true
	rt.source.interrupts[1].Final = true
	rt.source.interrupts[2].Count = 9
	delete(rt.containers.infos, process)
	rt.want(rt.read(time.Second), map[string]float64{name: 25})

	rt.source.interrupts[2].Count = 10
	rt.want(rt.read(vfioRetention), map[string]float64{name: 26})
	if len(rt.source.interrupts) != 1 || rt.source.interrupts[0].ID.Eventfd != 1 {
		t.Errorf("kernel entries = %+v, want only the eventfd", rt.source.interrupts)
	}
	rt.want(rt.read(vfioRetention), map[string]float64{name: 26})
}

func TestVfioReaderVectors(t *testing.T) {
	const start = 7

	rt := newVfioReaderTest(t)
	first, second := rt.addProcess(1, "pod"), rt.addProcess(2, "other")

	entry := func(id vfio.InterruptID, process vfio.Process, device, vector string, count uint64) vfio.Interrupts {
		return vfio.Interrupts{ID: id, Process: process, PciAddress: device, Vector: vector, Count: count}
	}
	wantSum := func(got map[string]float64, entries []vfio.Interrupts) {
		t.Helper()

		var total, counted float64
		for name, value := range got {
			if strings.HasPrefix(name, "kubenpu_interrupts_total{") {
				total += value
			}
		}
		for _, e := range entries {
			counted += float64(e.Count)
		}
		if total != counted {
			t.Errorf("sum over all vectors = %v, want %v", total, counted)
		}
	}

	rt.source.interrupts = []vfio.Interrupts{
		entry(vfio.InterruptID{Irq: 50}, first, tpuAddress, "1", 10),
		entry(vfio.InterruptID{Irq: 51}, first, tpuAddress, "37", 1),
		entry(vfio.InterruptID{Irq: 52}, first, tpuAddress, "unknown", 2),
		entry(vfio.InterruptID{Irq: 53}, first, tpuAddress, "2", 0),
		entry(vfio.InterruptID{Eventfd: 9, RegisteredNs: start, Irq: 60}, first, vfioAddress, "1", 4),
	}
	want := map[string]float64{
		interruptsName("pod", tpuAddress, "1", "tpu"):       10,
		interruptsName("pod", tpuAddress, "37", "tpu"):      1,
		interruptsName("pod", tpuAddress, "unknown", "tpu"): 2,
		interruptsName("pod", vfioAddress, "1", "vfio"):     4,
	}
	got := rt.read(0)
	rt.want(got, want)
	wantSum(got, rt.source.interrupts)

	rt.source.interrupts = append(rt.source.interrupts,
		entry(vfio.InterruptID{Eventfd: 1, RegisteredNs: start, Irq: 51}, first, tpuAddress, "37", 3),
		entry(vfio.InterruptID{Eventfd: 2, RegisteredNs: start, Irq: 51}, first, tpuAddress, "37", 5),
		entry(vfio.InterruptID{Eventfd: 1, RegisteredNs: start, Irq: 50}, first, tpuAddress, "1", 6),
	)
	want[interruptsName("pod", tpuAddress, "37", "tpu")] = 9
	want[interruptsName("pod", tpuAddress, "1", "tpu")] = 16
	rt.want(rt.read(time.Second), want)

	for i := range rt.source.interrupts {
		rt.source.interrupts[i].Final = true
	}
	rt.source.interrupts[1].Count++
	rt.source.interrupts[4].Count += 2
	rt.source.interrupts = append(rt.source.interrupts,
		entry(vfio.InterruptID{Eventfd: 1, RegisteredNs: start + 1, Irq: 51}, second, vfioAddress, "0", 8),
	)
	want[interruptsName("pod", tpuAddress, "37", "tpu")]++
	want[interruptsName("pod", vfioAddress, "1", "vfio")] += 2
	want[interruptsName("other", vfioAddress, "0", "vfio")] = 8
	entries := slices.Clone(rt.source.interrupts)
	rt.want(rt.read(time.Second), want)

	rt.want(rt.read(vfioRetention), want)
	if len(rt.source.interrupts) != 1 || rt.source.interrupts[0].Process != second {
		t.Errorf("kernel entries = %+v, want only the entry of the second process", rt.source.interrupts)
	}

	got = rt.read(vfioRetention)
	rt.want(got, want)
	wantSum(got, entries)
}

func TestVfioReaderSeededDMA(t *testing.T) {
	rt := newVfioReaderTest(t)
	seeded, opened := rt.addProcess(1, "seeded"), rt.addProcess(2, "opened")
	tpu := hw.GetVendorID("tpu")

	rt.source.files = []vfio.OpenFile{
		{Process: seeded, Major: vfioMajor, Seeded: true},
		{Process: seeded, Major: vfioMajor, Minor: 1},
		{Process: opened, Major: vfioMajor},
	}
	rt.source.mappings = []vfio.Mapping{
		{Process: seeded, VendorID: tpu, Bytes: 100, Seeded: true},
		{Process: seeded, VendorID: tpu, Bytes: 10},
		{Process: opened, VendorID: tpu, Bytes: 4096},
	}

	open := "kubenpu_device_open"
	dma := "kubenpu_dma_mapped_bytes"
	rt.want(rt.read(0), map[string]float64{
		open + deviceLabels("seeded", tpuAddress, "tpu"):   1,
		open + deviceLabels("seeded", vfioAddress, "vfio"): 1,
		open + deviceLabels("opened", tpuAddress, "tpu"):   1,
		dma + dmaLabels("opened", "tpu"):                   4096,
	})

	rt.source.files = rt.source.files[1:]
	rt.want(rt.read(time.Second), map[string]float64{
		open + deviceLabels("seeded", vfioAddress, "vfio"): 1,
		open + deviceLabels("opened", tpuAddress, "tpu"):   1,
		dma + dmaLabels("seeded", "tpu"):                   10,
		dma + dmaLabels("opened", "tpu"):                   4096,
	})
}

func TestSeededDevices(t *testing.T) {
	devices := map[deviceNode]deviceMeta{
		{major: vfioMajor}:           {pciAddress: tpuAddress},
		{major: vfioMajor, minor: 1}: {pciAddress: vfioAddress},
	}
	files := []vfio.OpenFile{
		{Process: vfio.Process{TGID: 1}, Major: vfioMajor, Seeded: true},
		{Process: vfio.Process{TGID: 1}, Major: vfioMajor, Minor: 1, Seeded: true},
		{Process: vfio.Process{TGID: 2}, Major: vfioMajor},
		{Process: vfio.Process{TGID: 3}, Major: vfioMajor, Minor: 1, Seeded: true},
		{Process: vfio.Process{TGID: 4}, Major: vfioMajor, Minor: 2, Seeded: true},
	}

	got := seededDevices(files, devices)
	want := map[uint32][]string{1: {tpuAddress, vfioAddress}, 3: {vfioAddress}}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("seededDevices() = %v, want %v", got, want)
	}
	if got = seededDevices(nil, devices); len(got) != 0 {
		t.Errorf("seededDevices(nil) = %v, want none", got)
	}
}

func TestVfioReaderErrors(t *testing.T) {
	errSource := errors.New("map read failed")

	rt := newVfioReaderTest(t)
	process := rt.addProcess(1, "pod")
	rt.source.files = []vfio.OpenFile{{Process: process, Major: vfioMajor}}
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(process, 1, 10)}
	name := interruptsName("pod", tpuAddress, testVector, "tpu")
	want := map[string]float64{
		"kubenpu_device_open" + deviceLabels("pod", tpuAddress, "tpu"): 1,
		name: 10,
	}
	rt.want(rt.read(0), want)

	rt.source.files = nil
	rt.source.err = errSource
	if err := rt.reader.Read(rt.now.Add(2 * vfioRetention)); !errors.Is(err, errSource) {
		t.Errorf("Read() error = %v, want %v", err, errSource)
	}
	rt.want(gatherValues(t, rt.collector), want)

	rt.source.err = nil
	rt.source.deleteErr = errSource
	rt.source.interrupts[0].Final = true
	if err := rt.reader.Read(rt.now.Add(3 * vfioRetention)); !errors.Is(err, errSource) {
		t.Errorf("Read() error = %v, want %v", err, errSource)
	}

	rt.source.deleteErr = nil
	rt.source.interrupts[0].Count = 12
	delete(want, "kubenpu_device_open"+deviceLabels("pod", tpuAddress, "tpu"))
	want[name] = 12
	rt.want(rt.read(4*vfioRetention), want)
}

func TestVfioReaderRun(t *testing.T) {
	rt := newVfioReaderTest(t)
	process := rt.addProcess(1, "pod")
	rt.source.files = []vfio.OpenFile{{Process: process, Major: vfioMajor}}
	rt.source.interrupts = []vfio.Interrupts{interruptsOf(process, 1, 10)}
	name := interruptsName("pod", tpuAddress, testVector, "tpu")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.reader.Run(ctx, time.Millisecond)
	}()

	deadline := time.Now().Add(10 * time.Second)
	for gatherValues(t, rt.collector)[name] != 10 {
		if time.Now().After(deadline) {
			t.Error("interrupts are not reported")
			break
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run() does not return after cancel")
	}
}

func TestVfioReaderReleasesMemory(t *testing.T) {
	const limit = 1 << 20
	rt := newVfioReaderTest(t)

	before := liveHeap()
	for i := range uint32(100_000) {
		rt.source.interrupts = append(rt.source.interrupts, interruptsOf(rt.addProcess(i, ""), uint64(i), 1))
	}
	if err := rt.reader.Read(rt.now); err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if used := liveHeap() - before; used < 10*limit {
		t.Fatalf("interrupts of 100000 processes use %d bytes, want at least %d", used, 10*limit)
	}

	rt.source.interrupts = nil
	for range 3 {
		rt.now = rt.now.Add(vfioRetention)
		if err := rt.reader.Read(rt.now); err != nil {
			t.Fatalf("Read() error = %v", err)
		}
	}
	if left := liveHeap() - before; left > limit {
		t.Errorf("%d bytes are left after all processes ended, want at most %d", left, limit)
	}
	runtime.KeepAlive(rt)
}

func liveHeap() int64 {
	runtime.GC()

	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}
