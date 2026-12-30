package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jrzayev/kubenpu/pkg/config"
	"github.com/jrzayev/kubenpu/pkg/discovery"
)

type loggedLines struct {
	t      *testing.T
	output strings.Builder
}

func captureLog(t *testing.T) *loggedLines {
	t.Helper()

	l := &loggedLines{t: t}
	flags := log.Flags()
	log.SetFlags(0)
	log.SetOutput(&l.output)
	t.Cleanup(func() {
		log.SetFlags(flags)
		log.SetOutput(os.Stderr)
	})

	return l
}

func (l *loggedLines) want(when string, lines ...string) {
	l.t.Helper()

	want := ""
	for _, line := range lines {
		want += line + "\n"
	}
	if got := l.output.String(); got != want {
		l.t.Errorf("%s: log = %q, want %q", when, got, want)
	}
	l.output.Reset()
}

func TestNewDevices(t *testing.T) {
	const (
		startAddress = "0000:00:04.0"
		newAddress   = "0000:00:05.0"
		otherAddress = "0000:00:06.0"
		message      = "tpu: new device %s, restart the agent to monitor it"
	)

	root := t.TempDir()
	vfioPath, iommuPath := filepath.Join(root, "vfio"), filepath.Join(root, "iommu_groups")
	add := func(group, number, address, pciID string) {
		writeFile(t, filepath.Join(root, "devices", address, "uevent"), "DRIVER=vfio-pci\nPCI_ID="+pciID+"\n")
		writeFile(t, filepath.Join(vfioPath, group, "dev"), number+"\n")
		link := filepath.Join(iommuPath, group, "devices", address)
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}
		if err := os.Symlink(filepath.Join(root, "devices", address), link); err != nil {
			t.Fatalf("Symlink() error = %v", err)
		}
	}
	remove := func(group string) {
		for _, path := range []string{filepath.Join(vfioPath, group), filepath.Join(iommuPath, group)} {
			if err := os.RemoveAll(path); err != nil {
				t.Fatalf("RemoveAll() error = %v", err)
			}
		}
	}

	add("11", "240:1", startAddress, "1AE0:0063")
	a, err := newAgent(config.Config{LSM: "off", SysfsVfioPath: vfioPath, SysfsIommuPath: iommuPath}, modeK8s, false)
	if err != nil {
		t.Fatalf("newAgent() error = %v", err)
	}
	if err = errors.Join(a.discoverDevices(), a.registerDevices()); err != nil {
		t.Fatalf("devices at start: error = %v", err)
	}

	output := captureLog(t)
	check := func(when string, lines ...string) {
		t.Helper()
		a.newDevices.check()
		output.want(when, lines...)
	}

	check("nothing changed")
	add("12", "240:2", newAddress, "1AE0:0063")
	check("new device", fmt.Sprintf(message, newAddress))
	check("same device again")
	add("13", "240:3", otherAddress, "1AE0:0063")
	add("14", "240:4", "0000:00:07.0", "8086:5917")
	check("same device and another one", fmt.Sprintf(message, otherAddress))

	remove("12")
	check("device removed")
	add("12", "240:2", newAddress, "1AE0:0063")
	check("device back", fmt.Sprintf(message, newAddress))

	remove("11")
	check("monitored device removed")
	add("11", "240:1", startAddress, "1AE0:0063")
	check("monitored device back")
	remove("11")
	check("monitored device removed again")
	add("11", "240:5", startAddress, "1AE0:0063")
	check("monitored device back with another number", fmt.Sprintf(message, startAddress))
}

func TestNewDevicesByVendor(t *testing.T) {
	const address = "0000:03:00.0"

	tests := []struct {
		driver string
		pciID  string
		own    bool
		vendor string
	}{
		{driver: "i915", vendor: "i915"},
		{driver: "xe", vendor: "xe"},
		{driver: "intel_vpu", vendor: "ivpu"},
		{driver: "qaic", vendor: "qaic"},
		{driver: "habanalabs", vendor: "habanalabs"},
		{driver: "amdxdna", own: true, vendor: "amdxdna"},
		{driver: "vfio-pci", pciID: "1AE0:0063", own: true, vendor: "tpu"},
		{driver: "vfio-pci", pciID: "10DE:27B8", own: true, vendor: "vfio"},
		{driver: "nvidia", own: true},
		{driver: "nvidia", vendor: "nvidia"},
		{driver: "amdgpu", own: true},
		{driver: "amdgpu", vendor: "amdgpu"},
		{driver: "ast"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s%s own handling %v", tt.driver, tt.pciID, tt.own), func(t *testing.T) {
			a := &agent{}
			if tt.own {
				a.nvidiaNodes, a.amdNodes = &nvidiaDevices{}, &amdDevices{}
			}

			device := discovery.Device{DriverName: tt.driver, PciID: tt.pciID, PciAddress: address, Nodes: []discovery.Node{{Major: 226}}}
			failure := errors.New("read failed")
			path := t.TempDir()
			devices := watchNewDevices(func() ([]discovery.Device, error) { return []discovery.Device{device}, failure }, a.isMonitored, path)
			writeFile(t, filepath.Join(path, "card0"), "")

			output := captureLog(t)
			devices.check()
			output.want("devices not readable", "failed to look for new devices: read failed")

			failure = nil
			devices.check()
			if tt.vendor == "" {
				output.want("devices readable")
			} else {
				output.want("devices readable", tt.vendor+": new device "+address+", restart the agent to monitor it")
			}
		})
	}
}
