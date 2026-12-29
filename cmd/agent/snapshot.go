package main

import (
	"errors"
	"os"

	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

type holderKey struct {
	tgid   uint32
	device string
}

func snapshotOpenDevices(devices map[deviceNode]deviceMeta, debug bool) ([]openfiles.Holder, error) {
	if len(devices) == 0 {
		return nil, nil
	}

	nodes := make([]openfiles.Device, 0, len(devices))
	for node := range devices {
		nodes = append(nodes, openfiles.Device{Major: node.major, Minor: node.minor})
	}

	holders, err := snapshotHolders(nodes, debug)
	if err != nil {
		return nil, err
	}

	return uniqueHolders(holders, devices), nil
}

func snapshotHolders(nodes []openfiles.Device, debug bool) ([]openfiles.Holder, error) {
	if os.Getpid() == 1 {
		return nil, errors.New("host PID namespace required, set hostPID")
	}

	return openfiles.Snapshot(nodes, debug)
}

func uniqueHolders(holders []openfiles.Holder, devices map[deviceNode]deviceMeta) []openfiles.Holder {
	seen := make(map[holderKey]struct{}, len(holders))
	unique := make([]openfiles.Holder, 0, len(holders))

	for _, holder := range holders {
		device, ok := devices[deviceNode{major: holder.Major, minor: holder.Minor}]
		if !ok {
			continue
		}

		key := holderKey{tgid: holder.TGID, device: device.pciAddress}
		if _, ok := seen[key]; ok {
			continue
		}

		seen[key] = struct{}{}
		unique = append(unique, holder)
	}

	return unique
}
