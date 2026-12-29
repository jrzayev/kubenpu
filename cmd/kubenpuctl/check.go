package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/cilium/ebpf/btf"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/lsm"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

const (
	statusOK   = "ok"
	statusWarn = "warn"
	statusFail = "fail"

	minKernelMajor = 6
	minKernelMinor = 1

	driMajor   = 226
	accelMajor = 261

	cgroupRoot = "/sys/fs/cgroup"
	btfPath    = "/sys/kernel/btf/vmlinux"
)

type checkResult struct {
	Name   string
	Status string
	Detail string
}

type deviceCheck struct {
	Driver  string
	Vendor  string
	Address string
	Nodes   string
	Numa    string
	Status  string
}

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Check that this node can run kubeNPU and which devices it supports",
	RunE: func(cmd *cobra.Command, args []string) error {
		devices, err := discovery.Discover(discoveryPaths)
		if err != nil {
			return err
		}

		root := os.Geteuid() == 0

		results := []checkResult{
			checkKernelRelease(),
			checkCgroupV2(cgroupRoot),
			checkBTF(btfPath),
			checkDrmIoctl(),
			checkBPFFeatures(root),
			checkBPFLSM(lsm.ActiveFile),
			checkPrivileges(root),
		}

		deviceChecks := checkDevices(devices, discoveryPaths)
		results = append(results, summarizeDevices(deviceChecks))

		out := cmd.OutOrStdout()
		printChecks(out, results)
		_, _ = fmt.Fprintln(out)
		printDeviceChecks(out, deviceChecks)

		failed := 0
		for _, r := range results {
			if r.Status == statusFail {
				failed++
			}
		}

		if failed > 0 {
			return fmt.Errorf("%d check(s) failed", failed)
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(checkCmd)
}

func parseKernelVersion(release string) (int, int, error) {
	fields := strings.SplitN(release, ".", 3)
	if len(fields) < 2 {
		return 0, 0, fmt.Errorf("unexpected kernel release %q", release)
	}

	major, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, 0, fmt.Errorf("unexpected kernel release %q", release)
	}

	minorField := fields[1]
	end := strings.IndexFunc(minorField, func(r rune) bool { return r < '0' || r > '9' })
	if end >= 0 {
		minorField = minorField[:end]
	}

	minor, err := strconv.Atoi(minorField)
	if err != nil {
		return 0, 0, fmt.Errorf("unexpected kernel release %q", release)
	}

	return major, minor, nil
}

func kernelReleaseResult(release string) checkResult {
	r := checkResult{Name: "kernel", Detail: release}

	major, minor, err := parseKernelVersion(release)
	if err != nil {
		r.Status = statusWarn
		r.Detail = err.Error()
		return r
	}

	if major < minKernelMajor || (major == minKernelMajor && minor < minKernelMinor) {
		r.Status = statusFail
		r.Detail = fmt.Sprintf("%s, required %d.%d+", release, minKernelMajor, minKernelMinor)
		return r
	}

	r.Status = statusOK
	return r
}

func checkKernelRelease() checkResult {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return checkResult{Name: "kernel", Status: statusWarn, Detail: err.Error()}
	}

	return kernelReleaseResult(unix.ByteSliceToString(uts.Release[:]))
}

func checkCgroupV2(root string) checkResult {
	r := checkResult{Name: "cgroup v2", Detail: root}

	if _, err := os.Stat(filepath.Join(root, "cgroup.controllers")); err != nil {
		r.Status = statusFail
		r.Detail = root + " is not cgroup v2"
		return r
	}

	r.Status = statusOK
	return r
}

func checkBTF(path string) checkResult {
	r := checkResult{Name: "kernel BTF", Detail: path}

	if _, err := os.Stat(path); err != nil {
		r.Status = statusFail
		r.Detail = path + " not found, required CONFIG_DEBUG_INFO_BTF=y"
		return r
	}

	r.Status = statusOK
	return r
}

func checkDrmIoctl() checkResult {
	r := checkResult{Name: "drm_ioctl hook"}

	spec, err := btf.LoadKernelSpec()
	if err != nil {
		r.Status = statusFail
		r.Detail = "kernel BTF is not readable: " + err.Error()
		return r
	}

	var fn *btf.Func
	if err := spec.TypeByName("drm_ioctl", &fn); err == nil {
		r.Status = statusOK
		r.Detail = "drm_ioctl found in vmlinux BTF"
		return r
	}

	if mod, err := btf.LoadKernelModuleSpec("drm"); err == nil {
		if err := mod.TypeByName("drm_ioctl", &fn); err == nil {
			r.Status = statusOK
			r.Detail = "drm_ioctl found in drm module BTF"
			return r
		}
	}

	r.Status = statusFail
	r.Detail = "drm_ioctl not found in kernel BTF, is the drm module loaded?"
	return r
}

func checkBPFFeatures(root bool) checkResult {
	r := checkResult{Name: "bpf features"}

	if !root {
		r.Status = statusWarn
		r.Detail = "skipped, needs root"
		return r
	}

	if err := loader.CheckKernel(); err != nil {
		r.Status = statusFail
		r.Detail = err.Error()
		return r
	}

	r.Status = statusOK
	r.Detail = "fentry, ring buffer and bpf_ktime_get_tai_ns supported"
	return r
}

func checkBPFLSM(path string) checkResult {
	r := checkResult{Name: "bpf lsm"}

	if err := lsm.CheckActive(path); err != nil {
		r.Status = statusWarn
		r.Detail = err.Error()
		if !errors.Is(err, lsm.ErrNotActive) {
			r.Detail += ", access control needs bpf in the lsm= boot parameter"
		}
		return r
	}

	r.Status = statusOK
	r.Detail = "bpf is an active LSM"
	return r
}

func checkPrivileges(root bool) checkResult {
	if root {
		return checkResult{Name: "privileges", Status: statusOK, Detail: "root"}
	}

	return checkResult{Name: "privileges", Status: statusWarn, Detail: "not root, trace needs root"}
}

func expectedMajor(nodePath string, paths discovery.Paths) (uint32, bool) {
	dir := filepath.Clean(filepath.Dir(nodePath))

	switch dir {
	case filepath.Clean(paths.AccelPath):
		return accelMajor, true
	case filepath.Clean(paths.DriPath):
		return driMajor, true
	}

	return 0, false
}

func checkDevices(devices []discovery.Device, paths discovery.Paths) []deviceCheck {
	checks := make([]deviceCheck, 0, len(devices))

	for _, d := range devices {
		c := deviceCheck{
			Driver:  d.DriverName,
			Vendor:  "-",
			Address: d.PciAddress,
			Numa:    d.NumaNode,
			Status:  statusOK,
		}

		nodes := make([]string, 0, len(d.Nodes))
		var problems []string

		for _, n := range d.Nodes {
			nodes = append(nodes, fmt.Sprintf("%d:%d", n.Major, n.Minor))

			if want, ok := expectedMajor(n.Path, paths); ok && n.Major != want {
				problems = append(problems, fmt.Sprintf("%s major %d, expected %d", n.Path, n.Major, want))
			}
		}
		c.Nodes = strings.Join(nodes, ",")

		vendor := hw.GetVendor(d)
		if vendor != nil {
			c.Vendor = vendor.Name()
		}

		switch {
		case len(problems) > 0:
			c.Status = statusWarn + ": " + strings.Join(problems, "; ")
		case vendor == nil:
			c.Status = "no vendor"
		}

		checks = append(checks, c)
	}

	sort.Slice(checks, func(i, j int) bool {
		return checks[i].Address < checks[j].Address
	})

	return checks
}

func summarizeDevices(checks []deviceCheck) checkResult {
	r := checkResult{Name: "devices"}

	supported := 0
	for _, c := range checks {
		if c.Vendor != "-" {
			supported++
		}
	}

	r.Detail = fmt.Sprintf("%d found, %d supported", len(checks), supported)

	if supported == 0 {
		r.Status = statusWarn
		return r
	}

	r.Status = statusOK
	return r
}

func printChecks(w io.Writer, results []checkResult) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)

	_, _ = fmt.Fprintln(tw, "CHECK\tSTATUS\tDETAIL")
	for _, r := range results {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Name, r.Status, r.Detail)
	}

	_ = tw.Flush()
}

func printDeviceChecks(w io.Writer, checks []deviceCheck) {
	if len(checks) == 0 {
		_, _ = fmt.Fprintln(w, "no DRM or accel devices found")
		return
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)

	_, _ = fmt.Fprintln(tw, "DRIVER\tVENDOR\tADDRESS\tNODES\tNUMA\tSTATUS")
	for _, c := range checks {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			c.Driver, c.Vendor, c.Address, c.Nodes, c.Numa, c.Status)
	}

	_ = tw.Flush()
}
