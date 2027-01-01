//
// Created by Javid Rzayev on 11.08.26.
//

package main

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/jrzayev/kubenpu/pkg/config"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	_ "github.com/jrzayev/kubenpu/pkg/hw/amdgpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/amdxdna"
	_ "github.com/jrzayev/kubenpu/pkg/hw/habanalabs"
	_ "github.com/jrzayev/kubenpu/pkg/hw/i915"
	_ "github.com/jrzayev/kubenpu/pkg/hw/ivpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/nvidia"
	_ "github.com/jrzayev/kubenpu/pkg/hw/qaic"
	_ "github.com/jrzayev/kubenpu/pkg/hw/tpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/vfio"
	_ "github.com/jrzayev/kubenpu/pkg/hw/xe"
	"github.com/jrzayev/kubenpu/pkg/kfd"
	"github.com/jrzayev/kubenpu/pkg/nvidia"
	"github.com/spf13/cobra"
)

const modulePath = "/sys/module"

var discoveryPaths = discovery.Paths{
	DriPath:         "/dev/dri",
	AccelPath:       "/dev/accel",
	SysfsDriPath:    "/sys/class/drm",
	SysfsAccelPath:  "/sys/class/accel",
	SysfsVfioPath:   "/sys/class/vfio",
	SysfsIommuPath:  "/sys/kernel/iommu_groups",
	SysfsPciPath:    "/sys/bus/pci/devices",
	SysfsKfdPath:    "/sys/class/kfd/kfd",
	ProcNvidiaPath:  "/proc/driver/nvidia",
	ProcDevicesPath: "/proc/devices",
}

func discoverDevices() ([]discovery.Device, error) {
	vfioPciIDs, err := discovery.ParsePciIDs(config.Load().VfioPciIDs)
	if err != nil {
		return nil, fmt.Errorf("KUBENPU_VFIO_PCI_IDS: %w", err)
	}

	return discovery.Discover(discoveryPaths, vfioPciIDs)
}

func sortedDevices(devices []discovery.Device) []discovery.Device {
	return slices.SortedFunc(slices.Values(devices), func(a, b discovery.Device) int {
		return strings.Compare(a.PciAddress, b.PciAddress)
	})
}

func formatNodes(nodes []discovery.Node) string {
	if len(nodes) == 0 {
		return "-"
	}

	numbers := make([]string, 0, len(nodes))
	for _, node := range nodes {
		numbers = append(numbers, fmt.Sprintf("%d:%d", node.Major, node.Minor))
	}

	return strings.Join(numbers, ",")
}

func readHooks(devices []discovery.Device, modulePath string) (map[string]string, error) {
	hooks := make(map[string]string)

	for _, device := range devices {
		var err error
		switch {
		case device.IsNvidia():
			hooks[device.PciAddress], err = hookLabel(modulePath, nvidia.ReadStatus)
		case device.PciAddress == discovery.Kfd:
			hooks[device.PciAddress], err = hookLabel(modulePath, kfd.ReadStatus)
		}
		if err != nil {
			return nil, err
		}
	}

	return hooks, nil
}

func printDevices(out io.Writer, devices []discovery.Device, hooks map[string]string) {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)

	header := "DRIVER\tPCI ID\tADDRESS\tNODES\tVENDOR\tNUMA"
	if len(hooks) > 0 {
		header += "\tHOOK"
	}
	_, _ = fmt.Fprintln(w, header)

	for _, device := range sortedDevices(devices) {
		vendorName := "-"
		if vendor := hw.GetVendor(device); vendor != nil {
			vendorName = vendor.Name()
		}

		pciID := device.PciID
		if pciID == "" {
			pciID = "-"
		}

		row := []string{device.DriverName, pciID, device.PciAddress, formatNodes(device.Nodes), vendorName, device.NumaNode}
		if hook, ok := hooks[device.PciAddress]; ok {
			row = append(row, hook)
		} else if len(hooks) > 0 {
			row = append(row, "-")
		}
		_, _ = fmt.Fprintln(w, strings.Join(row, "\t"))
	}

	_ = w.Flush()
}

var devicesCmd = &cobra.Command{
	Use:   "devices",
	Short: "Discover connected devices",
	RunE: func(cmd *cobra.Command, args []string) error {
		devices, err := discoverDevices()
		if err != nil {
			return err
		}

		addresses := amdgpuAddresses(devices)
		kfdDevice := kfdDevices(discoveryPaths)
		devices = append(devices, kfdDevice...)

		hooks, err := readHooks(devices, modulePath)
		if err != nil {
			return err
		}
		printDevices(os.Stdout, devices, hooks)

		if len(kfdDevice) > 0 {
			fmt.Println()
			printKfdFiles(os.Stdout, readKfdFiles(discoveryPaths.SysfsKfdPath, addresses))
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(devicesCmd)
}
