package main

import (
	"fmt"
	"log"
	"os"
	"slices"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
)

type newDevices struct {
	paths       []string
	discover    func() ([]discovery.Device, error)
	isMonitored func(device discovery.Device) bool
	errors      *rateLimitedLogger
	state       []string
	logged      map[string]struct{}
}

func watchNewDevices(discover func() ([]discovery.Device, error), isMonitored func(device discovery.Device) bool,
	paths ...string) *newDevices {
	d := &newDevices{
		paths:       paths,
		discover:    discover,
		isMonitored: isMonitored,
		errors:      newRateLimitedLogger(errorLogInterval),
	}
	d.state = d.readState()

	return d
}

func (d *newDevices) readState() []string {
	var state []string

	for _, path := range d.paths {
		entries, err := os.ReadDir(path)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			state = append(state, entry.Name())
		}
	}

	return state
}

func (d *newDevices) check() {
	state := d.readState()
	if slices.Equal(state, d.state) {
		return
	}

	devices, err := d.discover()
	if err != nil {
		d.errors.Print(fmt.Errorf("failed to look for new devices: %w", err))
		return
	}
	d.state = state

	logged := make(map[string]struct{})
	for _, device := range devices {
		vendor := hw.GetVendor(device)
		if vendor == nil || d.isMonitored(device) {
			continue
		}

		logged[device.PciAddress] = struct{}{}
		if _, ok := d.logged[device.PciAddress]; !ok {
			log.Printf("%s: new device %s, restart the agent to monitor it", vendor.Name(), device.PciAddress)
		}
	}
	d.logged = logged
}
