package discovery

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const PciVendorGoogle = "1ae0"

var pciIDPattern = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)

type PciIDs map[string]struct{}

func ParsePciIDs(values []string) (PciIDs, error) {
	ids := make(PciIDs, len(values))

	for _, value := range values {
		id := strings.ToLower(value)
		if !pciIDPattern.MatchString(id) {
			return nil, fmt.Errorf("invalid PCI ID %q, want vendor:device like 8086:5917", value)
		}
		ids[id] = struct{}{}
	}

	return ids, nil
}

func (ids PciIDs) accept(d Device) bool {
	if d.PciVendor() == PciVendorGoogle {
		return true
	}

	_, ok := ids[strings.ToLower(d.PciID)]
	return ok
}

func discoverVfio(vfioPath, iommuPath string, ids PciIDs) ([]Device, error) {
	entries, err := os.ReadDir(vfioPath)
	if err != nil {
		return nil, err
	}

	var result []Device
	for _, entry := range entries {
		group := entry.Name()
		if _, err := strconv.ParseUint(group, 10, 32); err != nil {
			continue
		}

		devices, err := vfioGroupDevices(filepath.Join(iommuPath, group, "devices"), ids)
		if err != nil {
			log.Printf("Failed to read devices of VFIO group %s: %v\n", group, err)
			continue
		}
		if len(devices) == 0 {
			continue
		}

		node, err := readNode(filepath.Join(vfioPath, group), filepath.Join(vfioDevPath, group))
		if err != nil {
			log.Printf("Failed to read device number of VFIO group %s: %v\n", group, err)
			continue
		}

		devices[0].Nodes = append([]Node{node}, devices[0].Nodes...)
		if len(devices) > 1 {
			log.Printf("VFIO group %s holds %d devices, opens of the group are reported for %s\n",
				group, len(devices), devices[0].PciAddress)
		}

		result = append(result, devices...)
	}

	return result, nil
}

func vfioGroupDevices(devicesPath string, ids PciIDs) ([]Device, error) {
	entries, err := os.ReadDir(devicesPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var devices []Device
	for _, entry := range entries {
		sysfsPath, err := filepath.EvalSymlinks(filepath.Join(devicesPath, entry.Name()))
		if err != nil {
			log.Printf("Failed to resolve device %s: %v\n", entry.Name(), err)
			continue
		}

		uevent, err := parseUevent(filepath.Join(sysfsPath, "uevent"))
		if err != nil {
			log.Printf("Failed to read uevent for device %s: %v\n", sysfsPath, err)
			continue
		}

		device := Device{
			DriverName: uevent["DRIVER"],
			SysfsPath:  sysfsPath,
			PciID:      uevent["PCI_ID"],
			PciAddress: filepath.Base(sysfsPath),
			NumaNode:   ReadNumaNode(sysfsPath),
		}
		if !device.IsVfio() || !ids.accept(device) {
			continue
		}

		device.Nodes = vfioDeviceNodes(sysfsPath)
		devices = append(devices, device)
	}

	return devices, nil
}

func vfioDeviceNodes(sysfsPath string) []Node {
	names, _ := filepath.Glob(filepath.Join(sysfsPath, "vfio-dev", "vfio*", "dev"))

	var nodes []Node
	for _, name := range names {
		dir := filepath.Dir(name)

		node, err := readNode(dir, filepath.Join(vfioDevPath, "devices", filepath.Base(dir)))
		if err != nil {
			log.Printf("Failed to read device number of %s: %v\n", dir, err)
			continue
		}
		nodes = append(nodes, node)
	}

	return nodes
}

func ReadIommuGroup(deviceSysfsPath string) (string, error) {
	group, err := os.Readlink(filepath.Join(deviceSysfsPath, "iommu_group"))
	if err != nil {
		return "", err
	}

	return filepath.Base(group), nil
}

func ReadMsiIrqs(deviceSysfsPath string) ([]uint32, error) {
	path := filepath.Join(deviceSysfsPath, "msi_irqs")

	entries, err := os.ReadDir(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	irqs := make([]uint32, 0, len(entries))
	for _, entry := range entries {
		irq, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil || irq == 0 {
			return nil, fmt.Errorf("invalid interrupt number %q in %s", entry.Name(), path)
		}
		irqs = append(irqs, uint32(irq))
	}

	return irqs, nil
}

func ReadIrqHandler(irqPath string, irq uint32) (string, error) {
	entries, err := os.ReadDir(filepath.Join(irqPath, strconv.FormatUint(uint64(irq), 10)))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	for _, entry := range entries {
		if entry.IsDir() {
			return entry.Name(), nil
		}
	}

	return "", nil
}

func readNode(sysfsPath, devPath string) (Node, error) {
	path := filepath.Join(sysfsPath, "dev")

	data, err := os.ReadFile(path)
	if err != nil {
		return Node{}, err
	}

	text := strings.TrimSpace(string(data))
	majorText, minorText, _ := strings.Cut(text, ":")

	major, majorErr := strconv.ParseUint(majorText, 10, 32)
	minor, minorErr := strconv.ParseUint(minorText, 10, 32)
	if majorErr != nil || minorErr != nil {
		return Node{}, fmt.Errorf("invalid device number %q in %s", text, path)
	}

	return Node{Major: uint32(major), Minor: uint32(minor), Path: devPath}, nil
}
