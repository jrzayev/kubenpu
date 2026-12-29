package kfd

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type GPUs struct {
	ComputeUnits map[string]uint64

	addresses map[uint32]string
	renderers map[uint32]string
	only      string
}

type topologyNode struct {
	gpu          uint32
	address      string
	renderMinor  uint32
	computeUnits uint64
}

func ReadGPUs(path string, pciAddresses []string) (GPUs, error) {
	gpus := GPUs{
		ComputeUnits: make(map[string]uint64),
		addresses:    make(map[uint32]string),
		renderers:    make(map[uint32]string),
	}
	if len(pciAddresses) == 1 {
		gpus.only = pciAddresses[0]
	}

	nodesPath := filepath.Join(path, "topology", "nodes")
	entries, err := os.ReadDir(nodesPath)
	if err != nil {
		return gpus, fmt.Errorf("failed to read GPUs: %w", err)
	}

	for _, entry := range entries {
		node, nerr := readTopologyNode(filepath.Join(nodesPath, entry.Name()))
		if nerr != nil {
			if err == nil {
				err = nerr
			}
			continue
		}
		if node.gpu == 0 {
			continue
		}

		address := gpus.only
		if address == "" {
			address = findAddress(node.address, pciAddresses)
		}
		if address == "" {
			continue
		}

		gpus.addresses[node.gpu] = address
		gpus.renderers[node.renderMinor] = address
		gpus.ComputeUnits[address] += node.computeUnits
	}

	if err != nil {
		clear(gpus.ComputeUnits)
	}

	return gpus, err
}

func (g GPUs) Address(gpu uint32) string {
	if address, ok := g.addresses[gpu]; ok {
		return address
	}

	return g.only
}

func (g GPUs) RendererAddress(minor uint32) string {
	if address, ok := g.renderers[minor]; ok {
		return address
	}

	return g.only
}

func findAddress(address string, pciAddresses []string) string {
	if slices.Contains(pciAddresses, address) {
		return address
	}

	slot, _, _ := strings.Cut(address, ".")
	found := ""
	for _, candidate := range pciAddresses {
		if !strings.HasPrefix(candidate, slot+".") {
			continue
		}
		if found != "" {
			return ""
		}
		found = candidate
	}

	return found
}

func readTopologyNode(path string) (topologyNode, error) {
	id, err := os.ReadFile(filepath.Join(path, "gpu_id"))
	if err != nil {
		return topologyNode{}, fmt.Errorf("failed to read GPU id: %w", err)
	}

	gpu, err := strconv.ParseUint(strings.TrimSpace(string(id)), 10, 32)
	if err != nil {
		return topologyNode{}, fmt.Errorf("invalid GPU id %q in %s", strings.TrimSpace(string(id)), path)
	}
	if gpu == 0 {
		return topologyNode{}, nil
	}

	values, err := readProperties(filepath.Join(path, "properties"),
		"domain", "location_id", "drm_render_minor", "simd_count", "simd_per_cu")
	if err != nil {
		return topologyNode{}, err
	}

	domain, location, renderMinor, simds, simdsPerUnit := values[0], values[1], values[2], values[3], values[4]
	if simdsPerUnit == 0 {
		return topologyNode{}, fmt.Errorf("simd_per_cu is 0 in %s", path)
	}

	return topologyNode{
		gpu:          uint32(gpu),
		address:      fmt.Sprintf("%04x:%02x:%02x.%x", domain, location>>8&0xFF, location>>3&0x1F, location&0x7),
		renderMinor:  renderMinor,
		computeUnits: uint64(simds / simdsPerUnit),
	}, nil
}

func readProperties(path string, names ...string) ([]uint32, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read GPU properties: %w", err)
	}

	found := make(map[string]string)
	for line := range strings.Lines(string(data)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		found[name] = value
	}

	values := make([]uint32, 0, len(names))
	for _, name := range names {
		value, perr := strconv.ParseUint(found[name], 10, 32)
		if perr != nil {
			return nil, fmt.Errorf("invalid %s %q in %s", name, found[name], path)
		}
		values = append(values, uint32(value))
	}

	return values, nil
}
