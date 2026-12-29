package kfd

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"strconv"
	"testing"
)

const (
	testAddress      = "0000:01:00.0"
	testOtherAddress = "0001:c1:00.0"
)

type testNode struct {
	gpu      uint32
	domain   uint32
	location uint32
	minor    uint32
	simds    uint32
}

func addNodes(t *testing.T, path string, nodes ...testNode) {
	t.Helper()

	for i, node := range nodes {
		perUnit := 4
		if node.gpu == 0 {
			perUnit = 0
		}
		writeFiles(t, filepath.Join(path, "topology", "nodes", strconv.Itoa(i)), map[string]string{
			"gpu_id": fmt.Sprintf("%d\n", node.gpu),
			"properties": fmt.Sprintf("cpu_cores_count 0\nsimd_count %d\nsimd_per_cu %d\nlocation_id %d\ndomain %d\ndrm_render_minor %d\nunique_id 9223372036854775809\n",
				node.simds, perUnit, node.location, node.domain, node.minor),
		})
	}
}

func TestReadGPUs(t *testing.T) {
	cpu := testNode{}
	first := testNode{gpu: testGPU, location: 0x100, minor: 128, simds: 1216}
	second := testNode{gpu: testOtherGPU, domain: 1, location: 0xc100, minor: 136, simds: 1024}
	partition := func(gpu, function, minor uint32) testNode {
		return testNode{gpu: gpu, location: 0x100 | function, minor: minor, simds: 152}
	}

	tests := []struct {
		name      string
		nodes     []testNode
		addresses []string
		want      map[uint32]string
		renderers map[uint32]string
		units     map[string]uint64
	}{
		{"no GPU", []testNode{cpu}, nil, map[uint32]string{testGPU: ""}, nil, nil},
		{"GPU without compute", []testNode{cpu}, []string{testAddress}, map[uint32]string{testGPU: testAddress}, nil, nil},
		{
			"one GPU", []testNode{cpu, first}, []string{testAddress},
			map[uint32]string{testGPU: testAddress}, map[uint32]string{128: testAddress},
			map[string]uint64{testAddress: 304},
		},
		{
			"two GPUs", []testNode{cpu, first, second}, []string{testAddress, testOtherAddress},
			map[uint32]string{testGPU: testAddress, testOtherGPU: testOtherAddress, 1: ""},
			map[uint32]string{128: testAddress, 136: testOtherAddress, 129: ""},
			map[string]uint64{testAddress: 304, testOtherAddress: 256},
		},
		{
			"partitions",
			[]testNode{cpu, partition(11, 0, 128), partition(12, 1, 129), partition(13, 7, 135), second},
			[]string{testAddress, testOtherAddress},
			map[uint32]string{11: testAddress, 12: testAddress, 13: testAddress, testOtherGPU: testOtherAddress},
			map[uint32]string{129: testAddress, 135: testAddress},
			map[string]uint64{testAddress: 114, testOtherAddress: 256},
		},
		{
			"partitions of one GPU", []testNode{partition(11, 0, 128), partition(12, 1, 129)}, []string{testAddress},
			map[uint32]string{11: testAddress, 12: testAddress}, map[uint32]string{129: testAddress},
			map[string]uint64{testAddress: 76},
		},
		{
			"GPUs that differ only in the function",
			[]testNode{partition(11, 0, 128), partition(12, 1, 129), partition(13, 2, 130)},
			[]string{"0000:01:00.0", "0000:01:00.1"},
			map[uint32]string{11: "0000:01:00.0", 12: "0000:01:00.1", 13: ""}, nil,
			map[string]uint64{"0000:01:00.0": 38, "0000:01:00.1": 38},
		},
		{
			"GPU without the driver", []testNode{first, second}, []string{testAddress, "0000:09:00.0"},
			map[uint32]string{testGPU: testAddress, testOtherGPU: ""}, nil,
			map[string]uint64{testAddress: 304},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := t.TempDir()
			addNodes(t, path, tt.nodes...)

			gpus, err := ReadGPUs(path, tt.addresses)
			if err != nil {
				t.Fatalf("ReadGPUs() error = %v", err)
			}
			for gpu, want := range tt.want {
				if got := gpus.Address(gpu); got != want {
					t.Errorf("Address(%d) = %q, want %q", gpu, got, want)
				}
			}
			for minor, want := range tt.renderers {
				if got := gpus.RendererAddress(minor); got != want {
					t.Errorf("RendererAddress(%d) = %q, want %q", minor, got, want)
				}
			}
			if !maps.Equal(gpus.ComputeUnits, tt.units) {
				t.Errorf("ComputeUnits = %v, want %v", gpus.ComputeUnits, tt.units)
			}
		})
	}
}

func TestReadGPUsErrors(t *testing.T) {
	first := testNode{gpu: testGPU, location: 0x100, minor: 128, simds: 1216}
	second := testNode{gpu: testOtherGPU, domain: 1, location: 0xc100, minor: 136, simds: 1024}
	both := []string{testAddress, testOtherAddress}

	tests := []struct {
		name  string
		files map[string]string
	}{
		{"id not readable", map[string]string{"1/gpu_id/x": ""}},
		{"invalid id", map[string]string{"1/gpu_id": "x\n"}},
		{"properties missing", map[string]string{"1/gpu_id": "7301\n"}},
		{"property missing", map[string]string{"1/gpu_id": "7301\n", "1/properties": "simd_count 4\nsimd_per_cu 4\ndomain 1\n"}},
		{"invalid property", map[string]string{"1/gpu_id": "7301\n", "1/properties": "simd_count 4\nsimd_per_cu 4\ndomain 1\nlocation_id -1\ndrm_render_minor 136\n"}},
		{"no compute units", map[string]string{"1/gpu_id": "7301\n", "1/properties": "simd_count 4\nsimd_per_cu 0\ndomain 1\nlocation_id 1\ndrm_render_minor 136\n"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := t.TempDir()
			addNodes(t, path, first)
			writeFiles(t, filepath.Join(path, "topology", "nodes"), tt.files)

			gpus, err := ReadGPUs(path, both)
			if err == nil {
				t.Fatal("ReadGPUs() error = nil, want an error")
			}
			if got, other := gpus.Address(testGPU), gpus.Address(testOtherGPU); got != testAddress || other != "" {
				t.Errorf("Address() = %q and %q, want %q and nothing", got, other, testAddress)
			}
			if len(gpus.ComputeUnits) != 0 {
				t.Errorf("ComputeUnits = %v, want none", gpus.ComputeUnits)
			}

			gpus, _ = ReadGPUs(path, both[:1])
			if got := gpus.Address(testOtherGPU); got != testAddress {
				t.Errorf("one GPU: Address() = %q, want %q", got, testAddress)
			}
		})
	}

	gpus, err := ReadGPUs(t.TempDir(), both)
	if !errors.Is(err, fs.ErrNotExist) || gpus.Address(second.gpu) != "" {
		t.Errorf("without the driver: ReadGPUs() error = %v, address %q", err, gpus.Address(second.gpu))
	}
}
