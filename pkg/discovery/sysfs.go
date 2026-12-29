//
// Created by Javid Rzayev on 11.08.26.
//

package discovery

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const maxListID = 1 << 16

func GetDeviceAddress(path string) (string, string, error) {
	devicePath := filepath.Join(path, "device")

	retDevicePath, err := filepath.EvalSymlinks(devicePath)
	if err != nil {
		return "", "", fmt.Errorf("resolve %s: %w", devicePath, err)
	}

	deviceAddress := filepath.Base(retDevicePath)

	return deviceAddress, retDevicePath, nil
}

func ReadUevent(drmPath string) (map[string]string, error) {
	ueventPath := filepath.Join(drmPath, "device", "uevent")

	uevent, err := parseUevent(ueventPath)
	if err != nil {
		return nil, err
	}

	if uevent["DRIVER"] == "" {
		return nil, fmt.Errorf("%s does not contain required field: DRIVER", ueventPath)
	}

	return uevent, nil
}

func parseUevent(ueventPath string) (map[string]string, error) {
	uevent := make(map[string]string)

	file, err := os.Open(ueventPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", ueventPath, err)
	}
	defer func(file *os.File) {
		err := file.Close()
		if err != nil {
			log.Printf("failed to close %s: %v\n", ueventPath, err)
		}
	}(file)

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}

		uevent[key] = value
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to scan %s: %w", ueventPath, err)
	}

	return uevent, nil
}

func ReadNumaNode(deviceSysfsPath string) string {
	data, err := os.ReadFile(filepath.Join(deviceSysfsPath, "numa_node"))
	if err != nil {
		return "-1"
	}
	return strings.TrimSpace(string(data))
}

func ParseIDList(list string) ([]int, error) {
	list = strings.TrimSpace(list)
	if list == "" {
		return nil, nil
	}

	var ids []int
	for _, part := range strings.Split(list, ",") {
		first, last, isRange := strings.Cut(part, "-")

		start, err := strconv.Atoi(first)
		if err != nil {
			return nil, fmt.Errorf("invalid id %q in list %q", first, list)
		}

		end := start
		if isRange {
			end, err = strconv.Atoi(last)
			if err != nil {
				return nil, fmt.Errorf("invalid id %q in list %q", last, list)
			}
		}

		if start < 0 || end < start || end >= maxListID {
			return nil, fmt.Errorf("invalid range %q in list %q", part, list)
		}

		for id := start; id <= end; id++ {
			ids = append(ids, id)
		}
	}

	return ids, nil
}

func ReadNodesWithCPUs(nodePath string) (map[int]bool, error) {
	path := filepath.Join(nodePath, "has_cpu")

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", path, err)
	}

	ids, err := ParseIDList(string(data))
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", path, err)
	}

	nodes := make(map[int]bool, len(ids))
	for _, id := range ids {
		nodes[id] = true
	}

	return nodes, nil
}
