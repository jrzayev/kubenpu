package discovery

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const testGPU = "0000:65:00.0"

type nvidiaTree struct {
	*vfioTree
}

func newNvidiaTree(t *testing.T) nvidiaTree {
	t.Helper()

	tree := newVfioTree(t)
	tree.paths.SysfsPciPath = filepath.Join(tree.root, "pci")
	tree.paths.ProcNvidiaPath = filepath.Join(tree.root, "proc-nvidia")
	tree.paths.ProcDevicesPath = filepath.Join(tree.root, "proc-devices")

	return nvidiaTree{tree}
}

func (n nvidiaTree) link(target, path string) {
	n.t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		n.t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.Symlink(target, path); err != nil {
		n.t.Fatalf("Symlink() error = %v", err)
	}
}

func (n nvidiaTree) addPciDevice(address, driver, vendor, class string) string {
	n.t.Helper()

	path := filepath.Join(n.root, "devices", address)
	uevent := "PCI_ID=10DE:27B8\nPCI_SLOT_NAME=" + address + "\n"
	if driver != "" {
		uevent = "DRIVER=" + driver + "\n" + uevent
		n.link(filepath.Join(n.root, "drivers", driver), filepath.Join(path, "driver"))
	}
	n.write(filepath.Join(path, "uevent"), uevent)
	n.write(filepath.Join(path, "vendor"), vendor+"\n")
	n.write(filepath.Join(path, "class"), class+"\n")
	n.write(filepath.Join(path, "numa_node"), "1\n")
	n.link(path, filepath.Join(n.paths.SysfsPciPath, address))

	return path
}

func (n nvidiaTree) addInformation(address, minor string) {
	n.t.Helper()

	n.write(filepath.Join(n.paths.ProcNvidiaPath, "gpus", address, "information"),
		"Model: \t\t NVIDIA L4\nIRQ:   \t\t 63\nBus Location: \t "+address+"\nDevice Minor: \t "+minor+"\nGPU Excluded:\t No\n")
}

func (n nvidiaTree) addGPU(address, driver, minor string) string {
	n.t.Helper()

	n.addInformation(address, minor)
	return n.addPciDevice(address, driver, "0x10de", "0x030200")
}

func TestDiscoverNvidia(t *testing.T) {
	for _, driver := range []string{"nvidia", "nvidia_rs"} {
		tree := newNvidiaTree(t)
		path := tree.addGPU(testGPU, driver, "2")

		devices := tree.discover()
		if len(devices) != 1 {
			t.Fatalf("%s: Discover() = %v, want one device", driver, devices)
		}

		got := devices[0]
		if resolved, err := filepath.EvalSymlinks(path); err != nil || got.SysfsPath != resolved {
			t.Errorf("%s: SysfsPath = %q, want %q (%v)", driver, got.SysfsPath, resolved, err)
		}
		if got.DriverName != driver || got.PciAddress != testGPU || got.PciID != "10DE:27B8" || got.NumaNode != "1" {
			t.Errorf("%s: device = %+v", driver, got)
		}
		if want := []Node{{Major: 195, Minor: 2, Path: "/dev/nvidia2"}}; !slices.Equal(got.Nodes, want) {
			t.Errorf("%s: nodes = %v, want %v", driver, got.Nodes, want)
		}
		if !got.IsNvidia() || got.IsVfio() {
			t.Errorf("%s: IsNvidia() = %v, IsVfio() = %v, want true, false", driver, got.IsNvidia(), got.IsVfio())
		}
	}
}

func TestDiscoverNvidiaWithDrmNodes(t *testing.T) {
	const (
		intel     = "0000:00:02.0"
		secondGPU = "0000:66:00.0"
	)

	tree := newNvidiaTree(t)
	tree.addGPU(testGPU, "nvidia", "0")
	tree.addGPU(secondGPU, "nvidia", "1")

	card0 := Node{Major: 226, Minor: 0, Path: "/dev/dri/card0"}
	card1 := Node{Major: 226, Minor: 1, Path: "/dev/dri/card1"}
	render := Node{Major: 226, Minor: 129, Path: "/dev/dri/renderD129"}
	devices := map[string]*Device{
		intel:   {DriverName: "i915", PciAddress: intel, Nodes: []Node{card0}},
		testGPU: {DriverName: "nvidia", PciAddress: testGPU, Nodes: []Node{card1, render}},
	}

	if err := discoverNvidia(tree.paths.ProcNvidiaPath, tree.paths.SysfsPciPath, devices); err != nil {
		t.Fatalf("discoverNvidia() error = %v", err)
	}

	want := map[string][]Node{
		intel:     {card0},
		testGPU:   {{Major: 195, Minor: 0, Path: "/dev/nvidia0"}, card1, render},
		secondGPU: {{Major: 195, Minor: 1, Path: "/dev/nvidia1"}},
	}
	if len(devices) != len(want) {
		t.Errorf("discoverNvidia() found %d devices, want %d", len(devices), len(want))
	}
	for address, nodes := range want {
		if device := devices[address]; device == nil || !slices.Equal(device.Nodes, nodes) {
			t.Errorf("%s = %+v, want nodes %v", address, device, nodes)
		}
	}
}

func TestDiscoverNvidiaOnly(t *testing.T) {
	tree := newNvidiaTree(t)
	tree.addGPU(testGPU, "nvidia", "0")
	tree.addGroup("12", "240:3")
	tree.addDevice("12", "0000:00:05.0", "vfio-pci", "8086:5917")

	if got := len(tree.discover("8086:5917")); got != 2 {
		t.Errorf("Discover() found %d devices, want the GPU and the VFIO device", got)
	}

	gpus, err := DiscoverNvidia(tree.paths)
	if err != nil {
		t.Fatalf("DiscoverNvidia() error = %v", err)
	}
	if len(gpus) != 1 || gpus[0].PciAddress != testGPU {
		t.Errorf("DiscoverNvidia() = %v, want only %s", gpus, testGPU)
	}
}

func TestDiscoverNvidiaIgnored(t *testing.T) {
	tests := []struct {
		name string
		add  func(tree nvidiaTree)
	}{
		{"no driver", func(nvidiaTree) {}},
		{"other driver", func(tree nvidiaTree) { tree.addGPU(testGPU, "vfio-pci", "0") }},
		{"no information", func(tree nvidiaTree) {
			tree.addPciDevice(testGPU, "nvidia", "0x10de", "0x030200")
			if err := os.MkdirAll(filepath.Join(tree.paths.ProcNvidiaPath, "gpus", testGPU), 0o755); err != nil {
				t.Fatalf("MkdirAll() error = %v", err)
			}
		}},
		{"no PCI device", func(tree nvidiaTree) { tree.addInformation(testGPU, "0") }},
		{"minor is not a number", func(tree nvidiaTree) { tree.addGPU(testGPU, "nvidia", "?") }},
		{"minor of the control node", func(tree nvidiaTree) { tree.addGPU(testGPU, "nvidia", "255") }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := newNvidiaTree(t)
			tt.add(tree)

			if devices := tree.discover(); len(devices) != 0 {
				t.Errorf("Discover() = %v, want none", devices)
			}
		})
	}
}

func TestNvidiaSharedNodes(t *testing.T) {
	control := Node{Major: 195, Minor: 255, Path: "/dev/nvidiactl"}

	tests := []struct {
		name    string
		data    string
		want    map[string]Node
		wantErr bool
	}{
		{name: "driver not loaded", data: "Character devices:\n  1 mem\n\nBlock devices:\n  8 sd\n",
			want: map[string]Node{NvidiaControl: control}},
		{name: "with uvm", data: "Character devices:\n  1 mem\n195 nvidia\n195 nvidiactl\n511 nvidia-uvm\n\nBlock devices:\n  8 sd\n",
			want: map[string]Node{NvidiaControl: control, NvidiaUvm: {Major: 511, Path: "/dev/nvidia-uvm"}}},
		{name: "block device with the same name", data: "Character devices:\n  1 mem\n\nBlock devices:\n511 nvidia-uvm\n",
			want: map[string]Node{NvidiaControl: control}},
		{name: "similar name", data: "Character devices:\n510 nvidia-uvm-tools\n\nBlock devices:\n",
			want: map[string]Node{NvidiaControl: control}},
		{name: "invalid major", data: "Character devices:\nx nvidia-uvm\n",
			want: map[string]Node{NvidiaControl: control}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "devices")
			if err := os.WriteFile(path, []byte(tt.data), 0o644); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}

			got, err := NvidiaSharedNodes(path)
			if (err != nil) != tt.wantErr {
				t.Errorf("NvidiaSharedNodes() error = %v, want error %v", err, tt.wantErr)
			}
			if len(got) != len(tt.want) {
				t.Errorf("NvidiaSharedNodes() = %v, want %v", got, tt.want)
			}
			for name, node := range tt.want {
				if got[name] != node {
					t.Errorf("%s = %v, want %v", name, got[name], node)
				}
			}
		})
	}

	if got, err := NvidiaSharedNodes(filepath.Join(t.TempDir(), "absent")); err == nil || got[NvidiaControl] != control {
		t.Errorf("NvidiaSharedNodes(absent) = %v, %v, want the control node and an error", got, err)
	}
}

func TestHasNvidia(t *testing.T) {
	tests := []struct {
		name string
		add  func(tree nvidiaTree)
		want bool
	}{
		{"empty", func(nvidiaTree) {}, false},
		{"GPU without driver", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "", "0x10de", "0x030200") }, true},
		{"GPU with another driver", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "nouveau", "0x10de", "0x030000") }, false},
		{"audio function", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "", "0x10de", "0x040300") }, false},
		{"other vendor", func(tree nvidiaTree) { tree.addPciDevice(testGPU, "", "0x8086", "0x030000") }, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := newNvidiaTree(t)
			tt.add(tree)

			if got := HasNvidia(nil, tree.paths); got != tt.want {
				t.Errorf("HasNvidia() = %v, want %v", got, tt.want)
			}
		})
	}

	if !HasNvidia([]Device{{DriverName: "i915"}, {DriverName: "nvidia"}}, Paths{}) {
		t.Error("HasNvidia(nvidia device) = false, want true")
	}
}
