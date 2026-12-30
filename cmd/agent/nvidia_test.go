package main

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/nvidia"
	"github.com/jrzayev/kubenpu/pkg/podmap"
)

const (
	gpuAddress      = "0000:65:00.0"
	otherGPUAddress = "0000:66:00.0"
)

type fakeAccess map[deviceNode]bool

func (f fakeAccess) AddDevice(major, minor uint32) error {
	f[deviceNode{major: major, minor: minor}] = true
	return nil
}

func (f fakeAccess) DeleteDevice(major, minor uint32) error {
	delete(f, deviceNode{major: major, minor: minor})
	return nil
}

type brokenAccess struct {
	fakeAccess
	broken bool
	added  int
}

func (b *brokenAccess) AddDevice(major, minor uint32) error {
	b.added++
	if b.broken {
		return errors.New("the map cannot be changed")
	}

	return b.fakeAccess.AddDevice(major, minor)
}

type fakeNvidiaSource struct {
	memory nvidia.Memory
	err    error
}

func (f *fakeNvidiaSource) Memory() (nvidia.Memory, error) {
	return f.memory, f.err
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func nvidiaPaths(t *testing.T, uvmMajor int) discovery.Paths {
	t.Helper()

	root := t.TempDir()
	paths := discovery.Paths{
		SysfsPciPath:    filepath.Join(root, "pci"),
		ProcNvidiaPath:  filepath.Join(root, "nvidia"),
		ProcDevicesPath: filepath.Join(root, "devices"),
	}
	setUvmMajor(t, paths, uvmMajor)

	return paths
}

func setUvmMajor(t *testing.T, paths discovery.Paths, major int) {
	t.Helper()

	data := "Character devices:\n195 nvidia\n"
	if major != 0 {
		data += fmt.Sprintf("%d nvidia-uvm\n", major)
	}
	writeFile(t, paths.ProcDevicesPath, data)
}

func addGPU(t *testing.T, paths discovery.Paths, address string, minor int) {
	t.Helper()

	writeFile(t, filepath.Join(paths.SysfsPciPath, address, "uevent"), "DRIVER=nvidia\nPCI_ID=10DE:27B8\n")
	writeFile(t, filepath.Join(paths.ProcNvidiaPath, "gpus", address, "information"), fmt.Sprintf("Device Minor: \t %d\n", minor))
}

func nodeNames(d *driverNodes) map[deviceNode]string {
	nodes := make(map[deviceNode]string)
	for node, device := range d.all() {
		nodes[node] = device.pciAddress
	}

	return nodes
}

func wantNodes(t *testing.T, when string, d *driverNodes, access fakeAccess, want map[deviceNode]string) {
	t.Helper()

	if got := nodeNames(d); !maps.Equal(got, want) {
		t.Errorf("%s: nodes = %v, want %v", when, got, want)
	}
	if len(access) != len(want) {
		t.Errorf("%s: protected nodes = %v, want %v", when, access, want)
	}
	for node := range want {
		if !access[node] {
			t.Errorf("%s: node %v is not protected", when, node)
		}
	}
}

func TestNvidiaDevices(t *testing.T) {
	control := deviceNode{major: 195, minor: 255}
	gpu := deviceNode{major: 195, minor: 0}
	otherGPU := deviceNode{major: 195, minor: 1}
	drm := deviceNode{major: 226, minor: 1}

	paths := nvidiaPaths(t, 0)
	collector := metrics.NewCollector()
	access := make(fakeAccess)
	d := newNvidiaDevices(paths, collector, nil)
	d.access = access
	for node := range d.nodes {
		access[node] = true
	}
	wantNodes(t, "no driver", &d.driverNodes, access, map[deviceNode]string{control: "nvidiactl"})

	addGPU(t, paths, gpuAddress, 0)
	setUvmMajor(t, paths, 511)
	d.refreshIfChanged()
	loaded := map[deviceNode]string{control: "nvidiactl", gpu: gpuAddress, {major: 511}: "nvidia-uvm"}
	wantNodes(t, "driver loaded", &d.driverNodes, access, loaded)

	setUvmMajor(t, paths, 510)
	d.refreshIfChanged()
	wantNodes(t, "same GPUs", &d.driverNodes, access, loaded)

	d.refresh()
	delete(loaded, deviceNode{major: 511})
	loaded[deviceNode{major: 510}] = "nvidia-uvm"
	wantNodes(t, "uvm loaded again", &d.driverNodes, access, loaded)

	addGPU(t, paths, otherGPUAddress, 1)
	d.refreshIfChanged()
	loaded[otherGPU] = otherGPUAddress
	wantNodes(t, "second GPU", &d.driverNodes, access, loaded)

	d.set([]discovery.Device{{DriverName: "nvidia", PciAddress: gpuAddress, Nodes: []discovery.Node{
		{Major: 195, Minor: 0}, {Major: 226, Minor: 1},
	}}, {DriverName: "i915", PciAddress: "0000:00:02.0", Nodes: []discovery.Node{{Major: 226}}}})
	loaded[drm] = gpuAddress
	wantNodes(t, "DRM node", &d.driverNodes, access, loaded)

	setUvmMajor(t, paths, 0)
	if err := os.RemoveAll(paths.ProcNvidiaPath); err != nil {
		t.Fatalf("RemoveAll() error = %v", err)
	}
	d.refresh()
	wantNodes(t, "driver unloaded", &d.driverNodes, access, map[deviceNode]string{
		control: "nvidiactl", gpu: gpuAddress, otherGPU: otherGPUAddress,
	})

	infos := 0
	for name := range gatherValues(t, collector) {
		if strings.HasPrefix(name, "kubenpu_device_info") {
			infos++
		}
	}
	if infos != 2 {
		t.Errorf("kubenpu_device_info has %d series, want 2", infos)
	}
}

func TestNvidiaDevicesTryAgain(t *testing.T) {
	log.SetOutput(&strings.Builder{})
	defer log.SetOutput(os.Stderr)

	paths := nvidiaPaths(t, 511)
	root := t.TempDir()
	paths.DriPath, paths.SysfsDriPath = filepath.Join(root, "dri"), filepath.Join(root, "drm")

	access := make(fakeAccess)
	d := newNvidiaDevices(paths, metrics.NewCollector(), nil)
	d.access = access
	for node := range d.nodes {
		access[node] = true
	}
	want := map[deviceNode]string{{major: 195, minor: 255}: "nvidiactl", {major: 511}: "nvidia-uvm"}

	writeFile(t, paths.DriPath, "")
	addGPU(t, paths, gpuAddress, 0)
	d.refreshIfChanged()
	wantNodes(t, "the devices cannot be read", &d.driverNodes, access, want)

	if err := os.Remove(paths.DriPath); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}
	d.refreshIfChanged()
	want[deviceNode{major: 195}] = gpuAddress
	wantNodes(t, "without nvidia_drm", &d.driverNodes, access, want)

	if err := os.MkdirAll(filepath.Join(paths.SysfsDriPath, "null"), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	for link, target := range map[string]string{
		filepath.Join(paths.SysfsDriPath, "null", "device"): filepath.Join(paths.SysfsPciPath, gpuAddress),
		paths.DriPath: "/dev",
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("Symlink() error = %v", err)
		}
	}
	d.refreshIfChanged()
	want[deviceNode{major: 1, minor: 3}] = gpuAddress
	wantNodes(t, "nvidia_drm loaded", &d.driverNodes, access, want)
}

func TestNvidiaDevicesProtectAgain(t *testing.T) {
	log.SetOutput(&strings.Builder{})
	defer log.SetOutput(os.Stderr)

	paths := nvidiaPaths(t, 511)
	access := &brokenAccess{fakeAccess: make(fakeAccess), broken: true}
	d := newNvidiaDevices(paths, metrics.NewCollector(), nil)
	d.access = access
	for node := range d.nodes {
		access.fakeAccess[node] = true
	}
	addGPU(t, paths, gpuAddress, 0)

	d.refreshIfChanged()
	d.refreshIfChanged()
	if gpu := (deviceNode{major: 195}); access.fakeAccess[gpu] || access.added != 2 {
		t.Errorf("broken map: protected = %v after %d calls, want false after 2", access.fakeAccess[gpu], access.added)
	}

	access.broken = false
	d.refreshIfChanged()
	d.refreshIfChanged()
	wantNodes(t, "map works again", &d.driverNodes, access.fakeAccess, nodeNames(&d.driverNodes))
	if access.added != 3 {
		t.Errorf("AddDevice() was called %d times, want 3", access.added)
	}
}

func TestAllNodes(t *testing.T) {
	intel := deviceMeta{pciAddress: "0000:00:02.0", vendor: "i915"}
	old := deviceMeta{pciAddress: "0000:66:00.0", vendor: "amdgpu"}
	gpu := deviceMeta{pciAddress: gpuAddress, vendor: "amdgpu"}
	a := &agent{nodes: map[deviceNode]deviceMeta{{major: 226}: intel, {major: 226, minor: 1}: old}}

	if got := a.allNodes(); !maps.Equal(got, a.nodes) {
		t.Errorf("without drivers: allNodes() = %v, want %v", got, a.nodes)
	}

	a.driverNodes = []*driverNodes{{}, {nodes: map[deviceNode]deviceMeta{{major: 226, minor: 1}: gpu}}}
	want := map[deviceNode]deviceMeta{{major: 226}: intel, {major: 226, minor: 1}: gpu}
	if got := a.allNodes(); !maps.Equal(got, want) {
		t.Errorf("allNodes() = %v, want %v", got, want)
	}

	p := a.newPipeline()
	for node, device := range want {
		if got, ok := p.device(node); !ok || got != device {
			t.Errorf("device(%v) = %v, %v, want %v", node, got, ok, device)
		}
	}
	if device, ok := p.device(deviceNode{major: 195}); ok {
		t.Errorf("device() = %v, want nothing", device)
	}

	var nvidiaTracer *nvidiaMonitor
	var amdTracer *amdMonitor
	if nvidiaTracer.usable() || amdTracer.usable() {
		t.Error("usable() = true without a driver, want false")
	}
}

func TestPipelineNvidia(t *testing.T) {
	paths := nvidiaPaths(t, 511)
	addGPU(t, paths, gpuAddress, 3)

	p := newTestPipeline(podmap.ContainerInfo{Namespace: "ns", PodName: "pod", ContainerName: "app"}, nil)
	devices := newNvidiaDevices(paths, p.collector, nil)
	devices.refresh()
	p.driverNodes = []*driverNodes{&devices.driverNodes}

	for _, event := range []loader.Event{
		{Major: 195, Minor: 255, Kind: uint8(hw.KindAlloc), AllocBytes: 4096},
		{Major: 195, Minor: 3},
		{Major: 511, Ret: -22},
		{Major: 195, Minor: 9},
	} {
		p.handle(queueItem{ioctl: event})
	}

	got := gatherValues(t, p.collector)
	const labels = "namespace=ns,pod=pod,vendor=nvidia}"
	for name, want := range map[string]float64{
		"kubenpu_ioctl_total{container=app,device=nvidiactl,kind=alloc," + labels:                        1,
		"kubenpu_alloc_bytes_total{container=app,device=nvidiactl," + labels:                             4096,
		"kubenpu_ioctl_total{container=app,device=" + gpuAddress + ",kind=unknown," + labels:             1,
		"kubenpu_ioctl_errors_total{container=app,device=nvidia-uvm,errno=EINVAL,kind=unknown," + labels: 1,
		"kubenpu_events_dropped_total{reason=" + metrics.ReasonDeviceUnknown + "}":                       1,
	} {
		if got[name] != want {
			t.Errorf("%s = %v, want %v", name, got[name], want)
		}
	}
}

func TestNvidiaReader(t *testing.T) {
	process := func(tgid uint32) nvidia.Process { return nvidia.Process{CgroupID: uint64(tgid / 10), TGID: tgid} }
	allocation := func(tgid, object uint32, bytes uint64) nvidia.Allocation {
		return nvidia.Allocation{ID: nvidia.AllocationID{Client: 1, Object: object, CreatedNs: 1}, Process: process(tgid), Bytes: bytes}
	}

	source := &fakeNvidiaSource{memory: nvidia.Memory{
		Processes: map[nvidia.Process]nvidia.Unknown{
			process(10): nvidia.Known,
			process(11): nvidia.Known,
			process(20): nvidia.Known,
			process(21): nvidia.UnknownOpenedBefore,
			process(30): nvidia.Known,
			process(90): nvidia.Known,
			process(91): nvidia.UnknownOpenedBefore,
		},
		Allocations: []nvidia.Allocation{
			allocation(10, 1, 100), allocation(10, 2, 20), allocation(11, 3, 3), allocation(11, 1, 100),
			allocation(20, 4, 7), allocation(90, 5, 9), allocation(99, 6, 9),
		},
	}}
	collector := metrics.NewCollector()
	reader := newNvidiaReader(source, collector, func(cgroupID uint64, _ uint32) (podmap.ContainerInfo, error) {
		if cgroupID == 9 {
			return podmap.ContainerInfo{}, podmap.ErrNotPod
		}
		return podmap.ContainerInfo{Namespace: "ns", PodName: fmt.Sprintf("pod-%d", cgroupID), ContainerName: "app"}, nil
	})

	memory := func() map[string]float64 {
		got := make(map[string]float64)
		for name, value := range gatherValues(t, collector) {
			if pod, ok := strings.CutPrefix(name, "kubenpu_gpu_memory_allocated_bytes{container=app,device=,namespace=ns,pod="); ok {
				got[strings.TrimSuffix(pod, ",vendor=nvidia}")] = value
			}
		}
		return got
	}

	var output strings.Builder
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)

	for range 2 {
		if err := reader.Read(); err != nil {
			t.Fatalf("Read() error = %v", err)
		}
	}
	if got, want := memory(), (map[string]float64{"pod-1": 123, "pod-3": 0}); !maps.Equal(got, want) {
		t.Errorf("memory = %v, want %v", got, want)
	}
	if got := strings.Count(output.String(), "\n"); got != 1 ||
		!strings.Contains(output.String(), "GPU memory of process 21 in ns/pod-2/app is unknown: it opened the device before the agent started") {
		t.Errorf("log = %q, want one line about process 21", output.String())
	}

	delete(source.memory.Processes, process(21))
	if err := reader.Read(); err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if got := memory()["pod-2"]; got != 7 || len(reader.logged) != 0 {
		t.Errorf("after the unknown process ended: memory = %v, logged %v, want 7, none", got, reader.logged)
	}

	source.memory, source.err = nvidia.Memory{}, nvidia.ErrMemoryNotTracked
	if err := reader.Read(); err != nil || len(memory()) != 0 {
		t.Errorf("not tracked: Read() error = %v, memory %v, want nil, none", err, memory())
	}

	source.err = errors.New("map closed")
	if err := reader.Read(); !errors.Is(err, source.err) || len(memory()) != 0 {
		t.Errorf("failed: Read() error = %v, memory %v, want %v, none", err, memory(), source.err)
	}
}

func TestNvidiaReaderLogsOldContainerOnce(t *testing.T) {
	source := &fakeNvidiaSource{}
	reader := newNvidiaReader(source, metrics.NewCollector(), func(uint64, uint32) (podmap.ContainerInfo, error) {
		return podmap.ContainerInfo{Namespace: "ns", PodName: "pod", ContainerName: "app"}, nil
	})

	var output strings.Builder
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)

	for tgid := range uint32(5) {
		source.memory.Processes = map[nvidia.Process]nvidia.Unknown{{CgroupID: 1, TGID: tgid}: nvidia.UnknownStartedBefore}
		if err := reader.Read(); err != nil {
			t.Fatalf("Read() error = %v", err)
		}
	}

	if got := strings.Count(output.String(), "\n"); got != 1 {
		t.Errorf("log has %d lines, want 1: %q", got, output.String())
	}
}

func TestNvidiaReaderForgetsOldContainer(t *testing.T) {
	const nestedCgroup = 100

	source := &fakeNvidiaSource{}
	gone := make(map[uint64]error)
	reader := newNvidiaReader(source, metrics.NewCollector(), func(cgroupID uint64, _ uint32) (podmap.ContainerInfo, error) {
		pod := fmt.Sprintf("pod-%d", cgroupID%nestedCgroup)
		return podmap.ContainerInfo{Namespace: "ns", PodName: pod, ContainerName: "app"}, gone[cgroupID]
	})

	var output strings.Builder
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)

	read := func(step string, wantLines, wantLogged int, processes ...nvidia.Process) {
		t.Helper()

		source.memory.Processes = make(map[nvidia.Process]nvidia.Unknown)
		for _, process := range processes {
			source.memory.Processes[process] = nvidia.UnknownStartedBefore
		}
		if err := reader.Read(); err != nil {
			t.Fatalf("%s: Read() error = %v", step, err)
		}
		if lines := strings.Count(output.String(), "\n"); lines != wantLines || len(reader.logged) != wantLogged {
			t.Errorf("%s: %d lines and %d logged containers, want %d and %d", step, lines, len(reader.logged), wantLines, wantLogged)
		}
	}

	read("process in a nested cgroup", 1, 1, nvidia.Process{CgroupID: nestedCgroup + 1, TGID: 9})
	gone[nestedCgroup+1] = podmap.ErrNotIndexed
	read("two processes", 1, 1, nvidia.Process{CgroupID: 1, TGID: 10}, nvidia.Process{CgroupID: 1, TGID: 11})
	read("one of them ended", 1, 1, nvidia.Process{CgroupID: 1, TGID: 11})
	read("no process, the container is still there", 1, 1)
	read("new process in the same container", 1, 1, nvidia.Process{CgroupID: 1, TGID: 12})

	gone[1] = errors.New("no answer")
	read("the container runtime does not answer", 1, 1)
	gone[1] = nil
	read("new process after that", 1, 1, nvidia.Process{CgroupID: 1, TGID: 13})

	gone[1] = fmt.Errorf("get container info: %w", podmap.ErrContainerNotFound)
	read("the container is gone", 1, 0)

	for cgroupID := uint64(2); cgroupID < 50; cgroupID++ {
		gone[cgroupID-1] = podmap.ErrNotIndexed
		read("new pod after a driver reload", int(cgroupID), 1, nvidia.Process{CgroupID: cgroupID, TGID: uint32(cgroupID)})
	}
}
