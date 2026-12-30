package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/kfd"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/podmap"
)

type fakeAmdHost struct {
	t     *testing.T
	root  string
	paths discovery.Paths
}

func newFakeAmdHost(t *testing.T) *fakeAmdHost {
	t.Helper()

	root := t.TempDir()
	h := &fakeAmdHost{t: t, root: root, paths: discovery.Paths{
		SysfsDriPath: filepath.Join(root, "drm"),
		SysfsPciPath: filepath.Join(root, "pci"),
		SysfsKfdPath: filepath.Join(root, "kfd"),
	}}
	writeFile(t, filepath.Join(h.paths.SysfsDriPath, "version"), "drm\n")

	return h
}

func (h *fakeAmdHost) addDrmNode(name string, minor int, device string) {
	h.t.Helper()

	path := filepath.Join(h.paths.SysfsDriPath, name)
	writeFile(h.t, filepath.Join(path, "dev"), fmt.Sprintf("226:%d\n", minor))
	if err := os.Symlink(filepath.Join(h.root, "devices", device), filepath.Join(path, "device")); err != nil {
		h.t.Fatalf("Symlink() error = %v", err)
	}
}

func (h *fakeAmdHost) addGPU(address string, card, renderer int) {
	h.t.Helper()

	writeFile(h.t, filepath.Join(h.root, "devices", address, "uevent"), "DRIVER=amdgpu\nPCI_ID=1002:74A5\n")
	h.addDrmNode(fmt.Sprintf("card%d", card), card, address)
	h.addDrmNode(fmt.Sprintf("renderD%d", renderer), renderer, address)
}

func (h *fakeAmdHost) addPartition(number, card, renderer int) {
	h.t.Helper()

	name := fmt.Sprintf("amdgpu_xcp_%d", number)
	writeFile(h.t, filepath.Join(h.root, "devices", name, "uevent"), "MODALIAS=platform:amdgpu_xcp\n")
	h.addDrmNode(fmt.Sprintf("card%d", card), card, name)
	h.addDrmNode(fmt.Sprintf("renderD%d", renderer), renderer, name)
}

func (h *fakeAmdHost) setKfd(major int) {
	h.t.Helper()

	writeFile(h.t, filepath.Join(h.paths.SysfsKfdPath, "dev"), fmt.Sprintf("%d:0\n", major))
}

func (h *fakeAmdHost) addTopologyNode(number int, gpu, location, renderer uint32) {
	h.t.Helper()

	path := filepath.Join(h.paths.SysfsKfdPath, "topology", "nodes", fmt.Sprint(number))
	writeFile(h.t, filepath.Join(path, "gpu_id"), fmt.Sprintf("%d\n", gpu))
	writeFile(h.t, filepath.Join(path, "properties"), fmt.Sprintf(
		"simd_count 1216\nsimd_per_cu 4\nlocation_id %d\ndomain 0\ndrm_render_minor %d\n", location, renderer))
}

func (h *fakeAmdHost) unload() {
	h.t.Helper()

	for _, path := range []string{h.paths.SysfsDriPath, h.paths.SysfsKfdPath} {
		if err := os.RemoveAll(path); err != nil {
			h.t.Fatalf("RemoveAll() error = %v", err)
		}
	}
}

func drmNode(minor uint32) deviceNode {
	return deviceNode{major: discovery.DrmMajor, minor: minor}
}

func TestAmdDevices(t *testing.T) {
	h := newFakeAmdHost(t)
	d := newAmdDevices(h.paths)
	access := make(fakeAccess)
	d.access = access
	wantNodes(t, "driver not loaded", &d.driverNodes, access, map[deviceNode]string{})

	h.setKfd(511)
	d.refreshIfChanged()
	want := map[deviceNode]string{{major: 511}: "kfd"}
	wantNodes(t, "driver without a GPU", &d.driverNodes, access, want)

	h.addGPU(gpuAddress, 1, 128)
	h.addPartition(1, 2, 129)
	d.refreshIfChanged()
	maps.Copy(want, map[deviceNode]string{
		drmNode(1): gpuAddress, drmNode(128): gpuAddress, drmNode(2): gpuAddress, drmNode(129): gpuAddress,
	})
	wantNodes(t, "one GPU", &d.driverNodes, access, want)

	h.addGPU(otherGPUAddress, 9, 136)
	h.addPartition(8, 10, 137)
	d.refreshIfChanged()
	maps.Copy(want, map[deviceNode]string{
		drmNode(2): "amdgpu_xcp_1", drmNode(129): "amdgpu_xcp_1", drmNode(9): otherGPUAddress, drmNode(136): otherGPUAddress,
		drmNode(10): "amdgpu_xcp_8", drmNode(137): "amdgpu_xcp_8",
	})
	wantNodes(t, "two GPUs, topology not readable", &d.driverNodes, access, want)

	h.addTopologyNode(0, 0, 0, 0)
	h.addTopologyNode(1, 11, 0x6500, 128)
	h.addTopologyNode(2, 12, 0x6501, 129)
	h.addTopologyNode(3, 13, 0x6600, 136)
	d.refreshIfChanged()
	want[drmNode(2)], want[drmNode(129)] = gpuAddress, gpuAddress
	wantNodes(t, "two GPUs with partitions", &d.driverNodes, access, want)

	h.setKfd(510)
	d.refreshIfChanged()
	delete(want, deviceNode{major: 511})
	want[deviceNode{major: 510}] = "kfd"
	wantNodes(t, "driver loaded again", &d.driverNodes, access, want)

	h.unload()
	d.refreshIfChanged()
	delete(want, deviceNode{major: 510})
	wantNodes(t, "driver unloaded", &d.driverNodes, access, want)
	if len(d.gpus) != 0 {
		t.Errorf("driver unloaded: GPUs = %v, want none", d.gpus)
	}
}

func TestAmdDevicesTriesAgain(t *testing.T) {
	h := newFakeAmdHost(t)
	h.addGPU(gpuAddress, 1, 128)
	number := filepath.Join(h.paths.SysfsDriPath, "card1", "dev")
	writeFile(t, number, "\n")

	log.SetOutput(&strings.Builder{})
	defer log.SetOutput(os.Stderr)

	d := newAmdDevices(h.paths)
	if len(d.all()) != 0 {
		t.Errorf("invalid number: nodes = %v, want none", d.all())
	}

	writeFile(t, number, "226:1\n")
	d.refreshIfChanged()
	if len(d.all()) != 2 {
		t.Errorf("nodes = %v, want two", d.all())
	}
}

func TestAmdDevicesProtectAgain(t *testing.T) {
	log.SetOutput(&strings.Builder{})
	defer log.SetOutput(os.Stderr)

	h := newFakeAmdHost(t)
	access := &brokenAccess{fakeAccess: make(fakeAccess), broken: true}
	d := newAmdDevices(h.paths)
	d.access = access

	h.setKfd(511)
	h.addGPU(gpuAddress, 1, 128)
	d.refreshIfChanged()
	if len(d.all()) != 3 || len(access.fakeAccess) != 0 {
		t.Errorf("broken map: nodes = %v, protected %v, want three, none", d.all(), access.fakeAccess)
	}

	access.broken = false
	d.refreshIfChanged()
	d.refreshIfChanged()
	wantNodes(t, "map works again", &d.driverNodes, access.fakeAccess, nodeNames(&d.driverNodes))
	if access.added != 6 {
		t.Errorf("AddDevice() was called %d times, want 6", access.added)
	}
}

func TestPipelineAmd(t *testing.T) {
	h := newFakeAmdHost(t)
	h.setKfd(511)
	h.addGPU(gpuAddress, 1, 128)
	devices := newAmdDevices(h.paths)

	p := newTestPipeline(podmap.ContainerInfo{Namespace: "ns", PodName: "pod", ContainerName: "app"}, nil)
	p.driverNodes = []*driverNodes{&devices.driverNodes}
	for _, event := range []loader.Event{
		{Major: 511, Kind: uint8(hw.KindAlloc), AllocBytes: 4096},
		{Major: 511, Kind: uint8(hw.KindAlloc), Ret: -12},
		{Major: 511, Kind: uint8(hw.KindWait)},
		{Major: discovery.DrmMajor, Minor: 128, Kind: uint8(hw.KindSubmit)},
		{Major: 511, Minor: 1},
	} {
		p.handle(queueItem{ioctl: event})
	}

	got := gatherValues(t, p.collector)
	const labels = "namespace=ns,pod=pod,vendor=amdgpu}"
	for name, want := range map[string]float64{
		"kubenpu_ioctl_total{container=app,device=kfd,kind=alloc," + labels:                     2,
		"kubenpu_ioctl_total{container=app,device=kfd,kind=wait," + labels:                      1,
		"kubenpu_ioctl_errors_total{container=app,device=kfd,errno=ENOMEM,kind=alloc," + labels: 1,
		"kubenpu_alloc_bytes_total{container=app,device=kfd," + labels:                          4096,
		"kubenpu_ioctl_total{container=app,device=" + gpuAddress + ",kind=submit," + labels:     1,
		"kubenpu_events_dropped_total{reason=" + metrics.ReasonDeviceUnknown + "}":              1,
	} {
		if got[name] != want {
			t.Errorf("%s = %v, want %v", name, got[name], want)
		}
	}
}

func samples(values ...any) map[uint32]kfd.Sample {
	result := make(map[uint32]kfd.Sample)
	for i, value := range values {
		switch v := value.(type) {
		case int:
			result[uint32(i)] = kfd.Sample{Value: uint64(v)}
		case error:
			result[uint32(i)] = kfd.Sample{Err: v}
		}
	}

	return result
}

func TestAmdReader(t *testing.T) {
	const first, partition, second = 0, 1, 2
	h := newFakeAmdHost(t)
	h.addTopologyNode(1, 100+first, 0x6500, 128)
	h.addTopologyNode(2, 100+partition, 0x6501, 129)
	h.addTopologyNode(3, 100+second, 0x6600, 136)
	gpus, err := kfd.ReadGPUs(h.paths.SysfsKfdPath, []string{gpuAddress, otherGPUAddress})
	if err != nil {
		t.Fatalf("ReadGPUs() error = %v", err)
	}

	shift := func(values map[uint32]kfd.Sample) map[uint32]kfd.Sample {
		shifted := make(map[uint32]kfd.Sample, len(values))
		for gpu, sample := range values {
			shifted[100+gpu] = sample
		}
		return shifted
	}
	process := func(tgid uint32, cgroupID uint64, memory, busy map[uint32]kfd.Sample) kfd.Process {
		return kfd.Process{TGID: tgid, Directory: uint64(tgid), CgroupID: cgroupID, Known: true, Rounds: 5,
			Usage: kfd.Usage{Memory: shift(memory), Busy: shift(busy)}}
	}
	unknown := func(rounds int) kfd.Process {
		p := process(90, 0, samples(7), samples(7))
		p.Known, p.Rounds = false, rounds
		return p
	}

	collector := metrics.NewCollector()
	reader := newAmdReader(collector, func(cgroupID uint64, _ uint32) (podmap.ContainerInfo, error) {
		if cgroupID == 9 {
			return podmap.ContainerInfo{}, podmap.ErrNotPod
		}
		return podmap.ContainerInfo{Namespace: "ns", PodName: fmt.Sprintf("pod-%d", cgroupID), ContainerName: "app"}, nil
	})

	var output strings.Builder
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)

	for round := range 4 {
		reader.report([]kfd.Process{
			process(10, 1, samples(100, 20, 3), samples(1, 2, 0)),
			process(11, 1, samples(1000, 0, 0), samples(4, 0, 0)),
			process(20, 2, samples(5, fs.ErrNotExist, 6), samples(fs.ErrNotExist, fs.ErrNotExist, 8)),
			process(21, 2, samples(5, 5, 5), samples(1, 1, 1)),
			process(30, 9, samples(7, 7, 7), samples(7, 7, 7)),
			unknown(round + 1),
		}, gpus)
	}

	got := gatherValues(t, collector)
	maps.DeleteFunc(got, func(name string, _ float64) bool { return !strings.HasPrefix(name, "kubenpu_gpu_") })
	series := func(name, device, pod string) string {
		return fmt.Sprintf("kubenpu_gpu_%s{container=app,device=%s,namespace=ns,pod=%s,vendor=amdgpu}", name, device, pod)
	}
	want := map[string]float64{
		series("memory_allocated_bytes", gpuAddress, "pod-1"):                     1120,
		series("memory_allocated_bytes", otherGPUAddress, "pod-1"):                3,
		series("memory_allocated_bytes", otherGPUAddress, "pod-2"):                11,
		series("compute_units_busy", gpuAddress, "pod-1"):                         7,
		series("compute_units_busy", otherGPUAddress, "pod-1"):                    0,
		series("compute_units_busy", otherGPUAddress, "pod-2"):                    9,
		"kubenpu_gpu_compute_units{device=" + gpuAddress + ",vendor=amdgpu}":      608,
		"kubenpu_gpu_compute_units{device=" + otherGPUAddress + ",vendor=amdgpu}": 304,
	}
	if !maps.Equal(got, want) {
		t.Errorf("metrics = %v, want %v", got, want)
	}
	if lines := strings.Count(output.String(), "\n"); lines != 1 || !strings.Contains(output.String(), "GPU memory of process 90 is unknown") {
		t.Errorf("log = %q, want one line about process 90", output.String())
	}

	reader.report(nil, kfd.GPUs{})
	for name := range gatherValues(t, collector) {
		if strings.HasPrefix(name, "kubenpu_gpu_") {
			t.Errorf("driver unloaded: %s is present, want absent", name)
		}
	}
}

func TestAmdReaderRemembersContainer(t *testing.T) {
	containers := map[uint32]string{10: "job"}
	collector := metrics.NewCollector()
	reader := newAmdReader(collector, func(_ uint64, tgid uint32) (podmap.ContainerInfo, error) {
		name, ok := containers[tgid]
		if !ok {
			return podmap.ContainerInfo{}, podmap.ErrNotIndexed
		}
		return podmap.ContainerInfo{Namespace: "ns", PodName: "pod", ContainerName: name}, nil
	})
	check := func(when string, directory uint64, want string) {
		t.Helper()

		reader.report([]kfd.Process{{TGID: 10, Directory: directory, Known: true,
			Usage: kfd.Usage{Memory: map[uint32]kfd.Sample{1: {Value: 5}}}}}, kfd.GPUs{})
		var got []string
		for name := range gatherValues(t, collector) {
			if _, labels, ok := strings.Cut(name, "kubenpu_gpu_memory_allocated_bytes{container="); ok {
				container, _, _ := strings.Cut(labels, ",")
				got = append(got, container)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: containers = %v, want %q", when, got, want)
		}
	}

	check("running", 1, "job")
	delete(containers, 10)
	check("process ended, the driver still counts it", 1, "job")
	check("container of a new process is not known yet", 2, "")
	containers[10] = "other"
	check("new process", 2, "other")
	reader.report(nil, kfd.GPUs{})
	if len(reader.containers) != 0 {
		t.Errorf("no processes: containers = %v, want none", reader.containers)
	}
}

func TestAmdReaderLogsTopologyOnce(t *testing.T) {
	reader := newAmdReader(metrics.NewCollector(), nil)

	var output strings.Builder
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)

	first, second := errors.New("first"), errors.New("second")
	for _, err := range []error{nil, first, first, second, nil, second, second} {
		reader.logTopology(err)
	}
	if got := strings.Count(output.String(), "\n"); got != 3 {
		t.Errorf("log has %d lines, want 3: %q", got, output.String())
	}
}

func TestAmdMonitorWaitsForDriver(t *testing.T) {
	h := newFakeAmdHost(t)
	a := &agent{
		collector:   metrics.NewCollector(),
		amdNodes:    newAmdDevices(h.paths),
		deviceStats: newDeviceStatsReader(),
		nodes:       map[deviceNode]deviceMeta{},
	}
	a.config.Interval = time.Minute

	log.SetOutput(&strings.Builder{})
	defer log.SetOutput(os.Stderr)

	m := a.startAmd()
	if !m.usable() {
		t.Error("usable() = false while waiting for the driver, want true")
	}
	for name, count := range map[string]func() (uint64, error){
		"DroppedEvents": m.DroppedEvents, "SkippedEvents": m.SkippedEvents, "UnreadableCalls": m.UnreadableCalls,
	} {
		if got, err := count(); got != 0 || err != nil {
			t.Errorf("%s() = %d, %v, want 0", name, got, err)
		}
	}

	if err := m.CloseReaders(); err != nil {
		t.Errorf("CloseReaders() error = %v", err)
	}
	if _, ok := <-m.sources; ok {
		t.Error("sources has an entry, want a closed channel")
	}
	if err := m.Close(); err != nil {
		t.Errorf("Close() error = %v", err)
	}
}

func TestAmdMonitorFindsNewGPUs(t *testing.T) {
	h := newFakeAmdHost(t)
	h.addGPU(gpuAddress, 1, 128)
	m := &amdMonitor{
		devices: newAmdDevices(h.paths),
		known:   map[deviceNode]deviceMeta{drmNode(1): {}, drmNode(128): {}},
	}
	if gpus := m.newGPUs(); len(gpus) != 0 {
		t.Errorf("known GPU: newGPUs() = %v, want none", gpus)
	}

	h.addGPU(otherGPUAddress, 2, 129)
	h.addPartition(1, 3, 130)
	m.devices.refreshIfChanged()
	gpus := m.newGPUs()
	if len(gpus) != 1 || gpus[0].PciAddress != otherGPUAddress || len(gpus[0].Nodes) != 2 {
		t.Errorf("newGPUs() = %v, want %s with two nodes", gpus, otherGPUAddress)
	}
	if gpus = m.newGPUs(); len(gpus) != 0 {
		t.Errorf("second call: newGPUs() = %v, want none", gpus)
	}
}
