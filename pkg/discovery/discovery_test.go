//
// Created by Javid Rzayev on 11.08.26.
//

package discovery

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadUevent(t *testing.T) {
	t.Run("reads i915 uevent", func(t *testing.T) {
		uevent, err := ReadUevent("testdata/i915")

		if err != nil {
			t.Fatalf("ReadUevent() error = %v, want nil", err)
		}

		if got, want := uevent["DRIVER"], "i915"; got != want {
			t.Errorf("DRIVER = %q, want %q", got, want)
		}

		if got, want := uevent["PCI_ID"], "8086:5917"; got != want {
			t.Errorf("PCI_ID = %q, want %q", got, want)
		}
	})

	t.Run("missing DRIVER returns error", func(t *testing.T) {
		uevent, err := ReadUevent("testdata/missing-driver")

		if err == nil {
			t.Fatalf("ReadUevent() error = nil, want error")
		}

		if uevent != nil {
			t.Errorf("ReadUevent() result = %#v, want nil", uevent)
		}
	})

	t.Run("missing PCI_ID is allowed", func(t *testing.T) {
		uevent, err := ReadUevent("testdata/no-pci-id")

		if err != nil {
			t.Fatalf("ReadUevent() error = %v, want nil", err)
		}

		if got, want := uevent["DRIVER"], "panthor"; got != want {
			t.Errorf("DRIVER = %q, want %q", got, want)
		}

		if _, ok := uevent["PCI_ID"]; ok {
			t.Errorf("PCI_ID is present, want it to be absent")
		}
	})

	t.Run("value containing equals is preserved", func(t *testing.T) {
		uevent, err := ReadUevent("testdata/equals-in-value")

		if err != nil {
			t.Fatalf("ReadUevent() error = %v, want nil", err)
		}

		if got, want := uevent["MODALIAS"], "pci:v00008086d00005917=extra"; got != want {
			t.Errorf("MODALIAS = %q, want %q", got, want)
		}
	})
}

func TestGetDeviceAddress(t *testing.T) {
	t.Run("resolves device symlink", func(t *testing.T) {
		root := t.TempDir()

		devicePath := filepath.Join(root, "i915")
		pciPath := filepath.Join(root, "0000:02:00.0")

		if err := os.MkdirAll(devicePath, 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}

		if err := os.MkdirAll(pciPath, 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}

		if err := os.Symlink(pciPath, filepath.Join(devicePath, "device")); err != nil {
			t.Fatalf("Symlink() error = %v", err)
		}

		address, sysfsPath, err := GetDeviceAddress(devicePath)
		if err != nil {
			t.Fatalf("GetDeviceAddress() error = %v, want nil", err)
		}

		if got, want := address, "0000:02:00.0"; got != want {
			t.Errorf("address = %q, want %q", got, want)
		}

		if got, want := sysfsPath, pciPath; got != want {
			t.Errorf("sysfsPath = %q, want %q", got, want)
		}
	})

	t.Run("missing device symlink returns error", func(t *testing.T) {
		root := t.TempDir()

		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}

		_, _, err := GetDeviceAddress(root)
		if err == nil {
			t.Fatalf("GetDeviceAddress() error = nil, want error")
		}
	})
}

func TestDiscover(t *testing.T) {
	t.Run("missing dri and accel paths returns empty result", func(t *testing.T) {
		paths := Paths{
			DriPath:        filepath.Join(t.TempDir(), "dri"),
			AccelPath:      filepath.Join(t.TempDir(), "accel"),
			SysfsDriPath:   filepath.Join(t.TempDir(), "sysfs-dri"),
			SysfsAccelPath: filepath.Join(t.TempDir(), "sysfs-accel"),
		}

		devices, err := Discover(paths, nil)

		if err != nil {
			t.Fatalf("Discover() error = %v, want nil", err)
		}

		if len(devices) != 0 {
			t.Errorf("Discover() returned %d devices, want 0", len(devices))
		}
	})

	t.Run("unreadable dri path returns error", func(t *testing.T) {
		root := t.TempDir()
		driPath := filepath.Join(root, "dri")
		if err := os.WriteFile(driPath, nil, 0o644); err != nil {
			t.Fatalf("WriteFile(dri) error = %v", err)
		}

		devices, err := Discover(Paths{
			DriPath:        driPath,
			AccelPath:      filepath.Join(root, "missing-accel"),
			SysfsDriPath:   filepath.Join(root, "sysfs-dri"),
			SysfsAccelPath: filepath.Join(root, "missing-sysfs-accel"),
		}, nil)

		if err == nil {
			t.Fatalf("Discover() error = nil, want error")
		}

		if errors.Is(err, os.ErrNotExist) {
			t.Errorf("Discover() error = %v, want an error other than os.ErrNotExist", err)
		}

		if devices != nil {
			t.Errorf("Discover() devices = %#v, want nil", devices)
		}
	})

	t.Run("empty dri and missing accel returns empty result", func(t *testing.T) {
		root := t.TempDir()

		driPath := filepath.Join(root, "dri")
		sysfsDriPath := filepath.Join(root, "sysfs-dri")

		if err := os.MkdirAll(driPath, 0o755); err != nil {
			t.Fatalf("MkdirAll(dri) error = %v", err)
		}

		if err := os.MkdirAll(sysfsDriPath, 0o755); err != nil {
			t.Fatalf("MkdirAll(sysfs-dri) error = %v", err)
		}

		devices, err := Discover(Paths{
			DriPath:        driPath,
			AccelPath:      filepath.Join(root, "missing-accel"),
			SysfsDriPath:   sysfsDriPath,
			SysfsAccelPath: filepath.Join(root, "missing-sysfs-accel"),
		}, nil)

		if err != nil {
			t.Fatalf("Discover() error = %v, want nil", err)
		}

		if len(devices) != 0 {
			t.Errorf("Discover() returned %d devices, want 0", len(devices))
		}
	})
}

func TestReadNumaNode(t *testing.T) {
	t.Run("reads numa node", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "numa_node"), []byte("1\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(numa_node) error = %v", err)
		}

		if got := ReadNumaNode(dir); got != "1" {
			t.Errorf("ReadNumaNode() = %q, want %q", got, "1")
		}
	})

	t.Run("missing file returns -1", func(t *testing.T) {
		if got := ReadNumaNode(t.TempDir()); got != "-1" {
			t.Errorf("ReadNumaNode() = %q, want %q", got, "-1")
		}
	})
}

func TestParseIDList(t *testing.T) {
	valid := []struct {
		name string
		list string
		want []int
	}{
		{name: "single id", list: "0", want: []int{0}},
		{name: "range", list: "0-3", want: []int{0, 1, 2, 3}},
		{name: "mixed with newline", list: "0-1,4,6-7\n", want: []int{0, 1, 4, 6, 7}},
		{name: "empty", list: "", want: nil},
	}

	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseIDList(tc.list)
			if err != nil {
				t.Fatalf("ParseIDList(%q) error = %v, want nil", tc.list, err)
			}

			if len(got) != len(tc.want) {
				t.Fatalf("ParseIDList(%q) = %v, want %v", tc.list, got, tc.want)
			}

			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("ParseIDList(%q) = %v, want %v", tc.list, got, tc.want)
				}
			}
		})
	}

	invalid := []string{"a", "-1", "3-1", "0-", "0,,1", "1-2-3", "0-65536"}
	for _, list := range invalid {
		t.Run("invalid "+list, func(t *testing.T) {
			if got, err := ParseIDList(list); err == nil {
				t.Errorf("ParseIDList(%q) = %v, want error", list, got)
			}
		})
	}
}

func TestReadNodesWithCPUs(t *testing.T) {
	t.Run("reads nodes with cpus", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "has_cpu"), []byte("0-1\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(has_cpu) error = %v", err)
		}

		nodes, err := ReadNodesWithCPUs(dir)
		if err != nil {
			t.Fatalf("ReadNodesWithCPUs() error = %v, want nil", err)
		}

		if len(nodes) != 2 || !nodes[0] || !nodes[1] {
			t.Errorf("ReadNodesWithCPUs() = %v, want nodes 0 and 1", nodes)
		}
	})

	t.Run("missing file returns error", func(t *testing.T) {
		if _, err := ReadNodesWithCPUs(t.TempDir()); err == nil {
			t.Errorf("ReadNodesWithCPUs() error = nil, want error")
		}
	})
}
