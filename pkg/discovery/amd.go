package discovery

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	Kfd      = "kfd"
	DrmMajor = 226

	kfdDevPath            = "/dev/kfd"
	driDevPath            = "/dev/dri"
	amdgpuDriver          = "amdgpu"
	amdgpuPartitionPrefix = "amdgpu_xcp"

	pciVendorAmd        = "0x1002"
	pciClassAccelerator = "0x12"
)

func (d Device) IsAmdgpu() bool {
	return d.DriverName == amdgpuDriver
}

func HasKfd(paths Paths) bool {
	_, err := KfdNode(paths.SysfsKfdPath)
	return err == nil || gpuWithoutDriver(paths.SysfsPciPath, pciVendorAmd, pciClassDisplay, pciClassAccelerator)
}

func KfdNode(kfdPath string) (Node, error) {
	return readNode(kfdPath, kfdDevPath)
}

func DiscoverAmdgpu(sysfsDriPath string) (gpus, partitions []Device, err error) {
	files, err := filepath.Glob(filepath.Join(sysfsDriPath, "*", "dev"))
	if err != nil {
		return nil, nil, err
	}

	for _, file := range files {
		path := filepath.Dir(file)

		node, nerr := readNode(path, filepath.Join(driDevPath, filepath.Base(path)))
		if errors.Is(nerr, fs.ErrNotExist) {
			continue
		}
		if nerr != nil {
			return nil, nil, fmt.Errorf("failed to read device number: %w", nerr)
		}

		if name, ok := amdgpuPartition(path); ok {
			partitions = addNode(partitions, Device{DriverName: amdgpuDriver, PciAddress: name}, node)
			continue
		}

		device, derr := readPciDevice(filepath.Join(path, "device"))
		if errors.Is(derr, fs.ErrNotExist) {
			continue
		}
		if derr != nil {
			return nil, nil, derr
		}
		if device.IsAmdgpu() {
			gpus = addNode(gpus, device, node)
		}
	}

	return gpus, partitions, nil
}

func addNode(devices []Device, device Device, node Node) []Device {
	i := slices.IndexFunc(devices, func(d Device) bool { return d.PciAddress == device.PciAddress })
	if i >= 0 {
		devices[i].Nodes = append(devices[i].Nodes, node)
		return devices
	}

	device.Nodes = []Node{node}
	return append(devices, device)
}

func amdgpuPartition(sysfsPath string) (string, bool) {
	target, err := os.Readlink(filepath.Join(sysfsPath, "device"))
	if err != nil {
		return "", false
	}

	name := filepath.Base(target)
	return name, strings.HasPrefix(name, amdgpuPartitionPrefix)
}
