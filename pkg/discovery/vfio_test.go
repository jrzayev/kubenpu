package discovery

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type vfioTree struct {
	t     *testing.T
	root  string
	paths Paths
}

func newVfioTree(t *testing.T) *vfioTree {
	t.Helper()

	root := t.TempDir()
	return &vfioTree{
		t:    t,
		root: root,
		paths: Paths{
			DriPath:        filepath.Join(root, "dev-dri"),
			AccelPath:      filepath.Join(root, "dev-accel"),
			SysfsDriPath:   filepath.Join(root, "drm"),
			SysfsAccelPath: filepath.Join(root, "accel"),
			SysfsVfioPath:  filepath.Join(root, "vfio"),
			SysfsIommuPath: filepath.Join(root, "iommu_groups"),
		},
	}
}

func (v *vfioTree) write(path, data string) {
	v.t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		v.t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		v.t.Fatalf("WriteFile() error = %v", err)
	}
}

func (v *vfioTree) addGroup(name, dev string) {
	v.t.Helper()

	v.write(filepath.Join(v.paths.SysfsVfioPath, name, "dev"), dev+"\n")
}

func (v *vfioTree) addDevice(group, address, driver, pciID string) string {
	v.t.Helper()

	sysfsPath := filepath.Join(v.root, "devices", address)
	v.write(filepath.Join(sysfsPath, "uevent"), "DRIVER="+driver+"\nPCI_ID="+pciID+"\nPCI_SLOT_NAME="+address+"\n")
	v.write(filepath.Join(sysfsPath, "numa_node"), "1\n")

	devices := filepath.Join(v.paths.SysfsIommuPath, group, "devices")
	if err := os.MkdirAll(devices, 0o755); err != nil {
		v.t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.Symlink(sysfsPath, filepath.Join(devices, address)); err != nil {
		v.t.Fatalf("Symlink() error = %v", err)
	}

	return sysfsPath
}

func (v *vfioTree) discover(pciIDs ...string) []Device {
	v.t.Helper()

	ids, err := ParsePciIDs(pciIDs)
	if err != nil {
		v.t.Fatalf("ParsePciIDs() error = %v", err)
	}

	devices, err := Discover(v.paths, ids)
	if err != nil {
		v.t.Fatalf("Discover() error = %v, want nil", err)
	}

	return devices
}

func addresses(devices []Device) []string {
	result := make([]string, 0, len(devices))
	for _, device := range devices {
		result = append(result, device.PciAddress)
	}

	return result
}

func TestDiscoverVfioDevice(t *testing.T) {
	tree := newVfioTree(t)
	tree.addGroup("12", "240:3")
	sysfsPath := tree.addDevice("12", "0000:00:04.0", "vfio-pci", "1AE0:0063")

	devices := tree.discover()
	if len(devices) != 1 {
		t.Fatalf("Discover() returned %d devices, want 1", len(devices))
	}

	resolved, err := filepath.EvalSymlinks(sysfsPath)
	if err != nil {
		t.Fatalf("EvalSymlinks() error = %v", err)
	}

	got := devices[0]
	if got.DriverName != "vfio-pci" || got.PciID != "1AE0:0063" || got.PciAddress != "0000:00:04.0" ||
		got.NumaNode != "1" || got.SysfsPath != resolved {
		t.Errorf("Discover() = %+v", got)
	}
	if want := []Node{{Major: 240, Minor: 3, Path: "/dev/vfio/12"}}; !slices.Equal(got.Nodes, want) {
		t.Errorf("Nodes = %+v, want %+v", got.Nodes, want)
	}
	if !got.IsVfio() || got.PciVendor() != PciVendorGoogle {
		t.Errorf("IsVfio() = %v, PciVendor() = %q, want true, %q", got.IsVfio(), got.PciVendor(), PciVendorGoogle)
	}
}

func TestDiscoverVfioCharacterDevice(t *testing.T) {
	tree := newVfioTree(t)
	tree.addGroup("12", "240:3")
	sysfsPath := tree.addDevice("12", "0000:00:04.0", "vfio-pci", "1ae0:0063")
	tree.write(filepath.Join(sysfsPath, "vfio-dev", "vfio7", "dev"), "241:7\n")

	devices := tree.discover()
	if len(devices) != 1 {
		t.Fatalf("Discover() returned %d devices, want 1", len(devices))
	}

	want := []Node{
		{Major: 240, Minor: 3, Path: "/dev/vfio/12"},
		{Major: 241, Minor: 7, Path: "/dev/vfio/devices/vfio7"},
	}
	if !slices.Equal(devices[0].Nodes, want) {
		t.Errorf("Nodes = %+v, want %+v", devices[0].Nodes, want)
	}
}

func TestDiscoverVfioCharacterDeviceWithoutNumber(t *testing.T) {
	tree := newVfioTree(t)
	tree.addGroup("12", "240:3")
	sysfsPath := tree.addDevice("12", "0000:00:04.0", "vfio-pci", "1ae0:0063")
	tree.write(filepath.Join(sysfsPath, "vfio-dev", "vfio7", "uevent"), "")

	devices := tree.discover()
	if len(devices) != 1 || len(devices[0].Nodes) != 1 {
		t.Errorf("Discover() = %+v, want one device with the group node", devices)
	}
}

func TestDiscoverVfioGroupWithSeveralDevices(t *testing.T) {
	tree := newVfioTree(t)
	tree.addGroup("12", "240:3")
	tree.addDevice("12", "0000:00:06.0", "vfio-pci", "1ae0:0063")
	second := tree.addDevice("12", "0000:00:05.0", "vfio-pci", "1ae0:0063")
	tree.addDevice("12", "0000:00:04.0", "vfio-pci", "10de:20b0")
	tree.addDevice("12", "0000:00:03.0", "pcieport", "8086:0001")
	tree.write(filepath.Join(second, "vfio-dev", "vfio1", "dev"), "241:1\n")

	devices := tree.discover()
	if got, want := addresses(devices), []string{"0000:00:05.0", "0000:00:06.0"}; !slices.Equal(got, want) {
		t.Fatalf("Discover() = %v, want %v", got, want)
	}

	if nodes := devices[0].Nodes; len(nodes) != 2 || !nodes[0].IsVfioGroup() || nodes[1].IsVfioGroup() {
		t.Errorf("Nodes of the first device = %+v, want the group and the character device", nodes)
	}
	if nodes := devices[1].Nodes; len(nodes) != 0 {
		t.Errorf("Nodes of the second device = %+v, want none", nodes)
	}
}

func TestDiscoverVfioFilter(t *testing.T) {
	tree := newVfioTree(t)
	tree.addGroup("1", "240:1")
	tree.addDevice("1", "0000:00:01.0", "vfio-pci", "8086:5917")
	tree.addGroup("2", "240:2")
	tree.addDevice("2", "0000:00:02.0", "vfio-pci", "10de:20b0")
	tree.addGroup("noiommu-3", "240:3")
	tree.addDevice("noiommu-3", "0000:00:03.0", "vfio-pci", "1ae0:0063")
	tree.addGroup("4", "240:4")
	tree.addDevice("4", "0000:00:04.0", "gve", "1ae0:0042")
	tree.addGroup("5", "240:5")
	tree.addDevice("5", "0000:00:05.0", "", "1ae0:0063")
	tree.addGroup("6", "240")
	tree.addDevice("6", "0000:00:06.0", "vfio-pci", "1ae0:0063")
	tree.addGroup("7", "240:7")

	if got := addresses(tree.discover()); len(got) != 0 {
		t.Errorf("Discover() = %v, want none", got)
	}
	if got, want := addresses(tree.discover("8086:5917")), []string{"0000:00:01.0"}; !slices.Equal(got, want) {
		t.Errorf("Discover() with a list = %v, want %v", got, want)
	}
}

func TestDiscoverVfioListIsCaseInsensitive(t *testing.T) {
	tree := newVfioTree(t)
	tree.addGroup("1", "240:1")
	tree.addDevice("1", "0000:00:01.0", "mlx5_vfio_pci", "15B3:101E")

	if got := addresses(tree.discover("15b3:101e")); len(got) != 1 {
		t.Errorf("Discover() = %v, want one device", got)
	}
	if got := addresses(tree.discover("15B3:101E")); len(got) != 1 {
		t.Errorf("Discover() = %v, want one device", got)
	}
}

func TestDiscoverVfioMissingDirectories(t *testing.T) {
	tree := newVfioTree(t)
	if got := tree.discover("8086:5917"); len(got) != 0 {
		t.Errorf("Discover() without directories = %+v, want none", got)
	}

	tree.addGroup("1", "240:1")
	if got := tree.discover("8086:5917"); len(got) != 0 {
		t.Errorf("Discover() without IOMMU groups = %+v, want none", got)
	}
}

func TestIsVfioGroup(t *testing.T) {
	tests := map[string]bool{
		"/dev/vfio/12":            true,
		"/dev/vfio/devices/vfio7": false,
		"/dev/dri/renderD128":     false,
		"/dev/accel/accel0":       false,
		"":                        false,
	}

	for path, want := range tests {
		if got := (Node{Path: path}).IsVfioGroup(); got != want {
			t.Errorf("IsVfioGroup(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestReadIommuGroup(t *testing.T) {
	path := t.TempDir()
	if _, err := ReadIommuGroup(path); err == nil {
		t.Error("ReadIommuGroup() without a link error = nil, want error")
	}

	if err := os.Symlink("../../../kernel/iommu_groups/12", filepath.Join(path, "iommu_group")); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	if got, err := ReadIommuGroup(path); err != nil || got != "12" {
		t.Errorf("ReadIommuGroup() = %q, %v, want 12, nil", got, err)
	}
}

func TestReadMsiIrqs(t *testing.T) {
	tree := newVfioTree(t)

	tests := []struct {
		name    string
		files   []string
		want    []uint32
		wantErr bool
	}{
		{name: "missing directory"},
		{name: "several interrupts", files: []string{"msi_irqs/130", "msi_irqs/24", "msi_irqs/131"}, want: []uint32{24, 130, 131}},
		{name: "not a number", files: []string{"msi_irqs/24", "msi_irqs/power"}, wantErr: true},
		{name: "zero", files: []string{"msi_irqs/0"}, wantErr: true},
		{name: "too large", files: []string{"msi_irqs/4294967296"}, wantErr: true},
		{name: "not a directory", files: []string{"msi_irqs"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := t.TempDir()
			for _, file := range tt.files {
				tree.write(filepath.Join(path, file), "msi\n")
			}

			got, err := ReadMsiIrqs(path)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ReadMsiIrqs() error = %v, wantErr %v", err, tt.wantErr)
			}

			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("ReadMsiIrqs() = %v, want %v", got, tt.want)
			}
		})
	}

	path := t.TempDir()
	if err := os.Mkdir(filepath.Join(path, "msi_irqs"), 0o755); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	if got, err := ReadMsiIrqs(path); err != nil || len(got) != 0 {
		t.Errorf("ReadMsiIrqs() of an empty directory = %v, %v, want none, nil", got, err)
	}
}

func TestReadIrqHandler(t *testing.T) {
	const name = "vfio-msix[37](0000:00:05.0)"

	tree := newVfioTree(t)
	path := t.TempDir()
	tree.write(filepath.Join(path, "24", "smp_affinity"), "f\n")
	tree.write(filepath.Join(path, "24", name, "file"), "")
	tree.write(filepath.Join(path, "25", "smp_affinity"), "f\n")
	tree.write(filepath.Join(path, "26"), "")

	tests := []struct {
		name    string
		irq     uint32
		want    string
		wantErr bool
	}{
		{name: "handler", irq: 24, want: name},
		{name: "no handler", irq: 25},
		{name: "not a directory", irq: 26, wantErr: true},
		{name: "unknown number", irq: 27},
	}

	for _, tt := range tests {
		if got, err := ReadIrqHandler(path, tt.irq); got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("%s: ReadIrqHandler() = %q, %v, want %q, error %v", tt.name, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestParsePciIDs(t *testing.T) {
	ids, err := ParsePciIDs([]string{"8086:5917", "10DE:20b0"})
	if err != nil {
		t.Fatalf("ParsePciIDs() error = %v, want nil", err)
	}
	for _, id := range []string{"8086:5917", "10de:20b0"} {
		if _, ok := ids[id]; !ok {
			t.Errorf("ParsePciIDs() = %v, want %s in it", ids, id)
		}
	}

	if ids, err = ParsePciIDs(nil); err != nil || len(ids) != 0 {
		t.Errorf("ParsePciIDs(nil) = %v, %v, want empty, nil", ids, err)
	}

	for _, value := range []string{"8086", "8086:", ":5917", "8086:591", "8086:59170", "0x8086:5917", "8086:591g", "8086 5917", "8086:5917\n"} {
		if _, err = ParsePciIDs([]string{"1234:11e8", value}); err == nil {
			t.Errorf("ParsePciIDs(%q) error = nil, want error", value)
		}
	}
}
