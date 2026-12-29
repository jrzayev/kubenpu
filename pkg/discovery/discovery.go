//
// Created by Javid Rzayev on 11.08.26.
//

package discovery

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

type Paths struct {
	DriPath         string
	AccelPath       string
	SysfsDriPath    string
	SysfsAccelPath  string
	SysfsVfioPath   string
	SysfsIommuPath  string
	SysfsPciPath    string
	SysfsKfdPath    string
	ProcNvidiaPath  string
	ProcDevicesPath string
}

func Discover(paths Paths, vfioPciIDs PciIDs) ([]Device, error) {
	devices, err := discoverHost(paths)
	if err != nil {
		return nil, err
	}

	vfioDevices, err := discoverVfio(paths.SysfsVfioPath, paths.SysfsIommuPath, vfioPciIDs)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}

	return append(devices, vfioDevices...), nil
}

func discoverHost(paths Paths) ([]Device, error) {
	devices := make(map[string]*Device)

	if err := discoverDevices(paths.DriPath, paths.SysfsDriPath, devices); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}

	if err := discoverDevices(paths.AccelPath, paths.SysfsAccelPath, devices); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}

	if err := discoverNvidia(paths.ProcNvidiaPath, paths.SysfsPciPath, devices); err != nil {
		return nil, err
	}

	result := make([]Device, 0, len(devices))
	for _, device := range devices {
		result = append(result, *device)
	}

	return result, nil
}

func discoverDevices(devPath, sysfsPath string, devices map[string]*Device) error {
	files, err := os.ReadDir(devPath)
	if err != nil {
		return err
	}

	for _, file := range files {
		if file.IsDir() {
			continue
		}

		fileType := file.Type()
		if fileType&os.ModeCharDevice == 0 {
			continue
		}

		fileFullPath := filepath.Join(devPath, file.Name())
		sysfsFullPath := filepath.Join(sysfsPath, file.Name())

		var stat unix.Stat_t
		if err := unix.Stat(fileFullPath, &stat); err != nil {
			log.Printf("Failed to get stat for file %v: %v\n", fileFullPath, err)
			continue
		}

		rdev := stat.Rdev
		major := unix.Major(rdev)
		minor := unix.Minor(rdev)

		if _, ok := amdgpuPartition(sysfsFullPath); ok {
			continue
		}

		uevent, err := ReadUevent(sysfsFullPath)
		if err != nil {
			log.Printf("Failed to read uevent for file %v: %v\n", sysfsFullPath, err)
			continue
		}

		deviceAddress, deviceSysfsPath, err := GetDeviceAddress(sysfsFullPath)
		if err != nil {
			log.Printf("Failed to get device address for file %v: %v\n", sysfsFullPath, err)
			continue
		}

		n := Node{
			Minor: minor,
			Major: major,
			Path:  fileFullPath,
		}

		device, ok := devices[deviceAddress]
		if !ok {
			device = &Device{
				DriverName: uevent["DRIVER"],
				SysfsPath:  deviceSysfsPath,
				PciID:      uevent["PCI_ID"],
				PciAddress: deviceAddress,
				NumaNode:   ReadNumaNode(deviceSysfsPath),
				Nodes:      []Node{n},
			}

			devices[deviceAddress] = device
			continue
		}

		device.Nodes = append(device.Nodes, n)
	}

	return nil
}
