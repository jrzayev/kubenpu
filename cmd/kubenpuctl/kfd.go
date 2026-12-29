package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"text/tabwriter"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/kfd"
	"github.com/jrzayev/kubenpu/pkg/modhook"
)

const amdgpuVendor = "amdgpu"

type kfdFile struct {
	Name     string
	State    string
	Readable bool
}

func kfdDevices(paths discovery.Paths) []discovery.Device {
	node, err := discovery.KfdNode(paths.SysfsKfdPath)
	if err != nil {
		return nil
	}

	return []discovery.Device{{
		DriverName: amdgpuVendor,
		PciAddress: discovery.Kfd,
		NumaNode:   "-",
		Nodes:      []discovery.Node{node},
	}}
}

func amdgpuAddresses(devices []discovery.Device) []string {
	var addresses []string
	for _, d := range devices {
		if d.IsAmdgpu() && d.PciAddress != discovery.Kfd {
			addresses = append(addresses, d.PciAddress)
		}
	}

	return addresses
}

func checkKfdHooks(modulePath string) checkResult {
	return moduleHooksResult("kfd hooks", modulePath, kfd.ReadStatus)
}

func checkKfdFiles(files []kfdFile) checkResult {
	r := checkResult{Name: "kfd files", Status: statusOK}

	details := make([]string, 0, len(files))
	for _, file := range files {
		if !file.Readable {
			r.Status = statusWarn
		}
		details = append(details, file.Name+": "+file.State)
	}

	r.Detail = strings.Join(details, "; ")
	return r
}

func readKfdFiles(path string, addresses []string) []kfdFile {
	processes, err := kfd.ReadUsage(path)

	return []kfdFile{
		usageFile("vram_<gpu_id>", processes, err, func(u kfd.Usage) map[uint32]kfd.Sample { return u.Memory }),
		usageFile("cu_occupancy", processes, err, func(u kfd.Usage) map[uint32]kfd.Sample { return u.Busy }),
		topologyFile(kfd.ReadGPUs(path, addresses)),
	}
}

func usageFile(name string, processes map[uint32]kfd.Usage, err error,
	samples func(usage kfd.Usage) map[uint32]kfd.Sample) kfdFile {
	if err == nil && len(processes) == 0 {
		return kfdFile{Name: name, State: "unknown, no process uses /dev/kfd now", Readable: true}
	}

	if err == nil {
		err = fs.ErrNotExist
	}
	for _, usage := range processes {
		for _, sample := range samples(usage) {
			if sample.Err == nil {
				return kfdFile{Name: name, State: "found", Readable: true}
			}
			err = sample.Err
		}
	}

	return kfdFile{Name: name, State: fileError(err)}
}

func topologyFile(gpus kfd.GPUs, err error) kfdFile {
	file := kfdFile{Name: "topology"}
	if err != nil {
		file.State = fileError(err)
		return file
	}

	var units uint64
	for _, count := range gpus.ComputeUnits {
		units += count
	}
	file.State = fmt.Sprintf("found, %d GPU(s) with %d compute units", len(gpus.ComputeUnits), units)
	file.Readable = true

	return file
}

func fileError(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "not found"
	}

	return "not readable, " + err.Error()
}

func printKfdFiles(out io.Writer, files []kfdFile) {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)

	_, _ = fmt.Fprintln(w, "KFD FILE\tSTATE")
	for _, file := range files {
		_, _ = fmt.Fprintf(w, "%s\t%s\n", file.Name, file.State)
	}

	_ = w.Flush()
}

func hookLabel(modulePath string, readStatus func(modulePath string) ([]modhook.Status, error)) (string, error) {
	hooks, err := readStatus(modulePath)
	if err != nil {
		return "", err
	}

	switch {
	case len(hooks) == 0:
		return modhook.HookNone.String(), nil
	case hooks[0].InUse != modhook.HookNone:
		return hooks[0].InUse.String(), nil
	}

	return hooks[0].Expected.String() + " (expected)", nil
}
