package main

import (
	"errors"
	"maps"
	"sync"
)

type accessDevices interface {
	AddDevice(major, minor uint32) error
	DeleteDevice(major, minor uint32) error
}

type driverNodes struct {
	access accessDevices

	mu    sync.RWMutex
	nodes map[deviceNode]deviceMeta
}

func (d *driverNodes) get(node deviceNode) (deviceMeta, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	device, ok := d.nodes[node]
	return device, ok
}

func (d *driverNodes) all() map[deviceNode]deviceMeta {
	d.mu.RLock()
	defer d.mu.RUnlock()

	return maps.Clone(d.nodes)
}

func (d *driverNodes) withMajor(major uint32) map[deviceNode]deviceMeta {
	nodes := d.all()
	maps.DeleteFunc(nodes, func(node deviceNode, _ deviceMeta) bool { return node.major != major })
	if nodes == nil {
		nodes = make(map[deviceNode]deviceMeta)
	}

	return nodes
}

func (d *driverNodes) replace(nodes map[deviceNode]deviceMeta) error {
	d.mu.Lock()
	old := d.nodes
	d.nodes = nodes
	d.mu.Unlock()

	if d.access == nil {
		return nil
	}

	var errs []error
	for node := range nodes {
		if _, ok := old[node]; !ok {
			errs = append(errs, d.access.AddDevice(node.major, node.minor))
		}
	}
	for node := range old {
		if _, ok := nodes[node]; !ok {
			errs = append(errs, d.access.DeleteDevice(node.major, node.minor))
		}
	}

	return errors.Join(errs...)
}
