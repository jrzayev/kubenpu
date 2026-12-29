package discovery

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	NvidiaControl = "nvidiactl"
	NvidiaUvm     = "nvidia-uvm"
	NvidiaMajor   = 195

	nvidiaControlMinor = 255
	nvidiaMaxGPUMinor  = 247
	nvidiaDevPath      = "/dev"

	pciVendorNvidia = "0x10de"
	pciClassDisplay = "0x03"
)

var nvidiaDrivers = []string{"nvidia", "nvidia_rs"}

func (d Device) IsNvidia() bool {
	return slices.Contains(nvidiaDrivers, d.DriverName)
}

func NvidiaGPUNames(procPath string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(procPath, "gpus"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read NVIDIA GPUs: %w", err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	return names, nil
}

func discoverNvidia(procPath, pciPath string, devices map[string]*Device) error {
	names, err := NvidiaGPUNames(procPath)
	if err != nil {
		return err
	}

	for _, name := range names {
		minor, err := readNvidiaMinor(filepath.Join(procPath, "gpus", name, "information"))
		if err != nil {
			log.Printf("Failed to read device minor of NVIDIA GPU %s: %v\n", name, err)
			continue
		}

		node := Node{
			Major: NvidiaMajor,
			Minor: minor,
			Path:  filepath.Join(nvidiaDevPath, "nvidia"+strconv.FormatUint(uint64(minor), 10)),
		}

		if device, ok := devices[name]; ok {
			device.Nodes = append([]Node{node}, device.Nodes...)
			continue
		}

		device, err := readPciDevice(filepath.Join(pciPath, name))
		if err != nil {
			log.Printf("Failed to read NVIDIA GPU %s: %v\n", name, err)
			continue
		}
		if !device.IsNvidia() {
			continue
		}

		device.Nodes = []Node{node}
		devices[name] = &device
	}

	return nil
}

func DiscoverNvidia(paths Paths) ([]Device, error) {
	devices, err := discoverHost(paths)
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(devices, func(d Device) bool { return !d.IsNvidia() }), nil
}

func readPciDevice(path string) (Device, error) {
	sysfsPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Device{}, fmt.Errorf("resolve %s: %w", path, err)
	}

	uevent, err := parseUevent(filepath.Join(sysfsPath, "uevent"))
	if err != nil {
		return Device{}, err
	}

	return Device{
		DriverName: uevent["DRIVER"],
		SysfsPath:  sysfsPath,
		PciID:      uevent["PCI_ID"],
		PciAddress: filepath.Base(sysfsPath),
		NumaNode:   ReadNumaNode(sysfsPath),
	}, nil
}

func readNvidiaMinor(path string) (uint32, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}

	for line := range strings.Lines(string(data)) {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "Device Minor" {
			continue
		}

		minor, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
		if err != nil || minor > nvidiaMaxGPUMinor {
			return 0, fmt.Errorf("invalid device minor %q in %s", strings.TrimSpace(value), path)
		}

		return uint32(minor), nil
	}

	return 0, fmt.Errorf("device minor not found in %s", path)
}

func NvidiaSharedNodes(procDevicesPath string) (map[string]Node, error) {
	nodes := map[string]Node{
		NvidiaControl: {
			Major: NvidiaMajor,
			Minor: nvidiaControlMinor,
			Path:  filepath.Join(nvidiaDevPath, NvidiaControl),
		},
	}

	major, ok, err := readCharMajor(procDevicesPath, NvidiaUvm)
	if err != nil {
		return nodes, err
	}
	if ok {
		nodes[NvidiaUvm] = Node{Major: major, Path: filepath.Join(nvidiaDevPath, NvidiaUvm)}
	}

	return nodes, nil
}

func readCharMajor(path, name string) (uint32, bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, false, fmt.Errorf("failed to read device majors: %w", err)
	}
	defer func() { _ = file.Close() }()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "Block devices:" {
			break
		}

		number, device, _ := strings.Cut(line, " ")
		if device != name {
			continue
		}

		major, err := strconv.ParseUint(number, 10, 32)
		if err != nil {
			return 0, false, fmt.Errorf("invalid major %q of %s in %s", number, name, path)
		}

		return uint32(major), true, nil
	}

	if err := scanner.Err(); err != nil {
		return 0, false, fmt.Errorf("failed to read device majors: %w", err)
	}

	return 0, false, nil
}

func HasNvidia(devices []Device, paths Paths) bool {
	return slices.ContainsFunc(devices, Device.IsNvidia) ||
		gpuWithoutDriver(paths.SysfsPciPath, pciVendorNvidia, pciClassDisplay)
}

func gpuWithoutDriver(pciPath, pciVendor string, pciClasses ...string) bool {
	entries, err := os.ReadDir(pciPath)
	if err != nil {
		return false
	}

	for _, entry := range entries {
		path := filepath.Join(pciPath, entry.Name())

		vendor, err := os.ReadFile(filepath.Join(path, "vendor"))
		if err != nil || strings.TrimSpace(string(vendor)) != pciVendor {
			continue
		}

		class, err := os.ReadFile(filepath.Join(path, "class"))
		if err != nil || !slices.ContainsFunc(pciClasses, func(prefix string) bool {
			return strings.HasPrefix(string(class), prefix)
		}) {
			continue
		}

		if _, err = os.Lstat(filepath.Join(path, "driver")); errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}

	return false
}
