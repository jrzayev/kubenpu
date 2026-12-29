package discovery

import (
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const testOtherGPU = "0000:66:00.0"

func newAmdTree(t *testing.T) nvidiaTree {
	t.Helper()

	tree := newNvidiaTree(t)
	tree.paths.SysfsDriPath = filepath.Join(tree.root, "drm")
	tree.paths.SysfsKfdPath = filepath.Join(tree.root, "kfd")
	tree.write(filepath.Join(tree.paths.SysfsDriPath, "version"), "drm 1.1.0 20060810\n")

	return tree
}

func (n nvidiaTree) addDrmNode(name, number, device string) {
	n.t.Helper()

	path := filepath.Join(n.root, "drm-devices", name)
	n.write(filepath.Join(path, "dev"), number+"\n")
	n.link(device, filepath.Join(path, "device"))
	n.link(path, filepath.Join(n.paths.SysfsDriPath, name))
}

func (n nvidiaTree) addPartition(name string) string {
	n.t.Helper()

	path := filepath.Join(n.root, "platform", name)
	n.write(filepath.Join(path, "uevent"), "MODALIAS=platform:amdgpu_xcp\n")

	return path
}

func nodeNames(devices []Device) map[string][]string {
	names := make(map[string][]string)
	for _, device := range devices {
		for _, node := range device.Nodes {
			names[device.PciAddress] = append(names[device.PciAddress], filepath.Base(node.Path))
		}
		slices.Sort(names[device.PciAddress])
	}

	return names
}

func assertNodeNames(t *testing.T, devices []Device, want map[string][]string) {
	t.Helper()

	got := nodeNames(devices)
	if len(got) != len(want) || len(devices) != len(want) {
		t.Errorf("devices = %v, want %v", got, want)
	}
	for address, names := range want {
		if !slices.Equal(got[address], names) {
			t.Errorf("nodes of %s = %v, want %v", address, got[address], names)
		}
	}
}

func TestDiscoverAmdgpu(t *testing.T) {
	tree := newAmdTree(t)
	gpu := tree.addPciDevice(testGPU, "amdgpu", "0x1002", "0x120000")
	other := tree.addPciDevice(testOtherGPU, "amdgpu", "0x1002", "0x120000")
	intel := tree.addPciDevice("0000:00:02.0", "i915", "0x8086", "0x030000")
	partition := tree.addPartition("amdgpu_xcp_1")

	tree.addDrmNode("card0", "226:0", intel)
	tree.addDrmNode("card1", "226:1", gpu)
	tree.addDrmNode("renderD128", "226:128", gpu)
	tree.addDrmNode("renderD129", "226:129", partition)
	tree.addDrmNode("card2", "226:2", partition)
	tree.addDrmNode("renderD130", "226:130", other)
	tree.addDrmNode("renderD131", "226:131", filepath.Join(tree.root, "gone"))
	if err := os.Mkdir(filepath.Join(tree.paths.SysfsDriPath, "card1-DP-1"), 0o755); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}

	gpus, partitions, err := DiscoverAmdgpu(tree.paths.SysfsDriPath)
	if err != nil {
		t.Fatalf("DiscoverAmdgpu() error = %v", err)
	}
	assertNodeNames(t, gpus, map[string][]string{testGPU: {"card1", "renderD128"}, testOtherGPU: {"renderD130"}})
	assertNodeNames(t, partitions, map[string][]string{"amdgpu_xcp_1": {"card2", "renderD129"}})

	if want := (Node{Major: 226, Minor: 1, Path: "/dev/dri/card1"}); gpus[0].Nodes[0] != want {
		t.Errorf("node = %+v, want %+v", gpus[0].Nodes[0], want)
	}
	if gpus[0].PciID != "10DE:27B8" || gpus[0].NumaNode != "1" || filepath.Base(gpus[0].SysfsPath) != testGPU {
		t.Errorf("GPU = %+v, want the PCI attributes", gpus[0])
	}
}

func TestDiscoverAmdgpuErrors(t *testing.T) {
	tree := newAmdTree(t)
	if gpus, partitions, err := DiscoverAmdgpu(filepath.Join(tree.root, "missing")); err != nil || gpus != nil || partitions != nil {
		t.Errorf("without DRM: DiscoverAmdgpu() = %v, %v, %v, want nothing", gpus, partitions, err)
	}

	tree.addDrmNode("card1", "x", tree.addPciDevice(testGPU, "amdgpu", "0x1002", "0x120000"))
	if _, _, err := DiscoverAmdgpu(tree.paths.SysfsDriPath); err == nil {
		t.Error("invalid device number: DiscoverAmdgpu() error = nil, want an error")
	}
}

func TestDiscoverSkipsPartitions(t *testing.T) {
	tree := newAmdTree(t)
	tree.addDrmNode("null", "1:3", tree.addPartition("amdgpu_xcp.0"))
	tree.paths.DriPath = "/dev"

	var output strings.Builder
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)

	devices, err := Discover(tree.paths, nil)
	if err != nil || len(devices) != 0 {
		t.Errorf("Discover() = %v, %v, want nothing", devices, err)
	}
	if !strings.Contains(output.String(), "/zero:") || strings.Contains(output.String(), "/null:") {
		t.Errorf("log = %q, want a line about zero and none about the partition", output.String())
	}
}

func TestKfdNode(t *testing.T) {
	tree := newAmdTree(t)
	if _, err := KfdNode(tree.paths.SysfsKfdPath); err == nil {
		t.Error("KfdNode() error = nil without the device, want an error")
	}

	tree.write(filepath.Join(tree.paths.SysfsKfdPath, "dev"), "511:0\n")
	node, err := KfdNode(tree.paths.SysfsKfdPath)
	if want := (Node{Major: 511, Path: "/dev/kfd"}); err != nil || node != want {
		t.Errorf("KfdNode() = %+v, %v, want %+v", node, err, want)
	}
}

func TestHasKfd(t *testing.T) {
	tests := []struct {
		name string
		add  func(tree nvidiaTree)
		want bool
	}{
		{"empty", func(nvidiaTree) {}, false},
		{"device", func(tree nvidiaTree) { tree.write(filepath.Join(tree.paths.SysfsKfdPath, "dev"), "511:0\n") }, true},
		{"graphics without driver", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "", "0x1002", "0x030000") }, true},
		{"accelerator without driver", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "", "0x1002", "0x120000") }, true},
		{"driver without the device", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "amdgpu", "0x1002", "0x120000") }, false},
		{"GPU for a virtual machine", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "vfio-pci", "0x1002", "0x120000") }, false},
		{"audio function", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "", "0x1002", "0x040300") }, false},
		{"other vendor", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "", "0x10de", "0x030200") }, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := newAmdTree(t)
			tt.add(tree)

			if got := HasKfd(tree.paths); got != tt.want {
				t.Errorf("HasKfd() = %v, want %v", got, tt.want)
			}
		})
	}
}
