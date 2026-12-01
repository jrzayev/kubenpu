package main

import (
	"errors"
	"log"
	"strconv"

	"github.com/jrzayev/kubenpu/pkg/config"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/sched"
)

type schedTarget struct {
	device   discovery.Device
	vendorID uint32
	node     int
	ioctls   map[uint32]hw.Kind
}

func startSchedExt(cfg config.Config, devices []discovery.Device, debug bool) (*sched.Scheduler, error) {
	cpuNodes, err := discovery.ReadNodesWithCPUs(cfg.SysfsNodePath)
	if err != nil {
		return nil, err
	}

	if len(cpuNodes) < 2 {
		return nil, errors.New("fewer than two NUMA nodes have CPUs, placement hints have no effect")
	}

	var targets []schedTarget
	for _, device := range devices {
		vendor := hw.GetVendor(device)
		if vendor == nil {
			continue
		}

		node, perr := strconv.Atoi(device.NumaNode)
		if perr != nil || node < 0 || node > sched.MaxNode {
			log.Printf("sched_ext: device %s has no usable NUMA node %q, skipped", device.PciAddress, device.NumaNode)
			continue
		}

		if !cpuNodes[node] {
			log.Printf("sched_ext: device %s is on NUMA node %d without CPUs, skipped", device.PciAddress, node)
			continue
		}

		targets = append(targets, schedTarget{
			device:   device,
			vendorID: hw.GetVendorID(vendor.Name()),
			node:     node,
			ioctls:   vendor.Ioctls(),
		})
	}

	if len(targets) == 0 {
		return nil, errors.New("no supported device is attached to a NUMA node with CPUs")
	}

	s, err := sched.New(sched.Options{
		HintTTL: cfg.SchedHintTTL,
		Debug:   debug,
	})
	if err != nil {
		return nil, err
	}

	for _, target := range targets {
		for _, n := range target.device.Nodes {
			if err = s.AddDevice(n.Major, n.Minor, target.vendorID, target.node); err != nil {
				return nil, errors.Join(err, s.Close())
			}
		}

		for nr, kind := range target.ioctls {
			if err = s.AddIoctl(target.vendorID, nr, uint8(kind)); err != nil {
				return nil, errors.Join(err, s.Close())
			}
		}

		log.Printf("sched_ext: device %s placement hint NUMA node %d", target.device.PciAddress, target.node)
	}

	if err = s.Attach(); err != nil {
		return nil, errors.Join(err, s.Close())
	}

	return s, nil
}
