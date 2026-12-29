//
// Created by Javid Rzayev on 11.08.26.
//

package main

import (
	"fmt"
	"os"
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
	_ "github.com/jrzayev/kubenpu/pkg/hw/qaic"
	_ "github.com/jrzayev/kubenpu/pkg/hw/tpu"
	_ "github.com/jrzayev/kubenpu/pkg/hw/vfio"
	_ "github.com/jrzayev/kubenpu/pkg/hw/xe"
	"github.com/spf13/cobra"
)

var discoveryPaths = discovery.Paths{
	DriPath:        "/dev/dri",
	AccelPath:      "/dev/accel",
	SysfsDriPath:   "/sys/class/drm",
	SysfsAccelPath: "/sys/class/accel",
	SysfsVfioPath:  "/sys/class/vfio",
	SysfsIommuPath: "/sys/kernel/iommu_groups",
}

func discoverDevices() ([]discovery.Device, error) {
	vfioPciIDs, err := discovery.ParsePciIDs(config.Load().VfioPciIDs)
	if err != nil {
		return nil, fmt.Errorf("KUBENPU_VFIO_PCI_IDS: %w", err)
	}

	return discovery.Discover(discoveryPaths, vfioPciIDs)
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

var devicesCmd = &cobra.Command{
	Use:   "devices",
	Short: "Discover connected devices",
	RunE: func(cmd *cobra.Command, args []string) error {
		devices, err := discoverDevices()
		if err != nil {
			return err
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		defer func(w *tabwriter.Writer) {
			_ = w.Flush()
		}(w)

		_, _ = fmt.Fprintln(w, "DRIVER\tPCI ID\tADDRESS\tNODES\tVENDOR\tNUMA")

		for _, device := range devices {
			vendorName := "-"
			if vendor := hw.GetVendor(device); vendor != nil {
				vendorName = vendor.Name()
			}

			pciID := device.PciID
			if pciID == "" {
				pciID = "-"
			}

			_, _ = fmt.Fprintf(
				w,
				"%s\t%s\t%s\t%s\t%s\t%s\n",
				device.DriverName,
				pciID,
				device.PciAddress,
				formatNodes(device.Nodes),
				vendorName,
				device.NumaNode,
			)
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(devicesCmd)
}
