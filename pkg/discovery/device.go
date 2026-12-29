//
// Created by Javid Rzayev on 11.08.26.
//

package discovery

import (
	"path/filepath"
	"strings"
)

const (
	vfioDriver  = "vfio"
	vfioDevPath = "/dev/vfio"
)

type Node struct {
	Minor uint32
	Major uint32
	Path  string
}

func (n Node) IsVfioGroup() bool {
	return filepath.Dir(n.Path) == vfioDevPath
}

type Device struct {
	DriverName string
	SysfsPath  string
	PciID      string
	PciAddress string
	NumaNode   string
	Nodes      []Node
}

func (d Device) IsVfio() bool {
	return strings.Contains(d.DriverName, vfioDriver)
}

func (d Device) PciVendor() string {
	vendor, _, _ := strings.Cut(d.PciID, ":")
	return strings.ToLower(vendor)
}
