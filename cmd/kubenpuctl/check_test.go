package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/modhook"
)

func TestParseKernelVersion(t *testing.T) {
	tests := []struct {
		release   string
		major     int
		minor     int
		wantError bool
	}{
		{"6.8.0-45-generic", 6, 8, false},
		{"7.0.0", 7, 0, false},
		{"6.15-rc1", 6, 15, false},
		{"6.1.0+", 6, 1, false},
		{"6", 0, 0, true},
		{"abc.def", 0, 0, true},
		{"", 0, 0, true},
	}

	for _, tt := range tests {
		major, minor, err := parseKernelVersion(tt.release)
		if (err != nil) != tt.wantError {
			t.Errorf("parseKernelVersion(%q) error = %v, wantError %v", tt.release, err, tt.wantError)
			continue
		}

		if major != tt.major || minor != tt.minor {
			t.Errorf("parseKernelVersion(%q) = %d.%d, want %d.%d", tt.release, major, minor, tt.major, tt.minor)
		}
	}
}

func TestKernelReleaseResult(t *testing.T) {
	tests := []struct {
		release string
		want    string
	}{
		{"5.15.0-100-generic", statusFail},
		{"6.0.9", statusFail},
		{"6.1.0", statusOK},
		{"6.8.0-45-generic", statusOK},
		{"7.0.0", statusOK},
		{"weird", statusWarn},
	}

	for _, tt := range tests {
		if got := kernelReleaseResult(tt.release).Status; got != tt.want {
			t.Errorf("kernelReleaseResult(%q).Status = %q, want %q", tt.release, got, tt.want)
		}
	}
}

func TestCheckCgroupV2(t *testing.T) {
	dir := t.TempDir()

	if got := checkCgroupV2(dir).Status; got != statusFail {
		t.Errorf("checkCgroupV2(no controllers) = %q, want %q", got, statusFail)
	}

	if err := os.WriteFile(filepath.Join(dir, "cgroup.controllers"), []byte("cpu io\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if got := checkCgroupV2(dir).Status; got != statusOK {
		t.Errorf("checkCgroupV2(controllers) = %q, want %q", got, statusOK)
	}
}

func TestCheckBTF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vmlinux")

	if got := checkBTF(path).Status; got != statusFail {
		t.Errorf("checkBTF(missing) = %q, want %q", got, statusFail)
	}

	if err := os.WriteFile(path, []byte{0}, 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if got := checkBTF(path).Status; got != statusOK {
		t.Errorf("checkBTF(present) = %q, want %q", got, statusOK)
	}
}

func TestCheckPrivilegesAndFeatures(t *testing.T) {
	if got := checkPrivileges(true).Status; got != statusOK {
		t.Errorf("checkPrivileges(root) = %q, want %q", got, statusOK)
	}

	if got := checkPrivileges(false).Status; got != statusWarn {
		t.Errorf("checkPrivileges(not root) = %q, want %q", got, statusWarn)
	}

	if got := checkBPFFeatures(false).Status; got != statusWarn {
		t.Errorf("checkBPFFeatures(not root) = %q, want %q", got, statusWarn)
	}
}

func TestCheckBPFLSM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lsm")

	r := checkBPFLSM(path)
	if r.Status != statusWarn || !strings.Contains(r.Detail, "lsm=") {
		t.Errorf("checkBPFLSM(missing) = %+v, want %q with an lsm= hint", r, statusWarn)
	}

	tests := map[string]string{
		"lockdown,capability,yama,apparmor":     statusWarn,
		"capability,bpfilter":                   statusWarn,
		"lockdown,capability,yama,apparmor,bpf": statusOK,
		"capability,bpf\n":                      statusOK,
	}

	for active, want := range tests {
		if err := os.WriteFile(path, []byte(active), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}

		r = checkBPFLSM(path)
		if r.Status != want {
			t.Errorf("checkBPFLSM(%q) = %q, want %q", active, r.Status, want)
		}
		if want == statusWarn && !strings.Contains(r.Detail, "lsm=") {
			t.Errorf("checkBPFLSM(%q).Detail = %q, want an lsm= hint", active, r.Detail)
		}
	}
}

func functionsSpec(t *testing.T, names ...string) *btf.Spec {
	t.Helper()

	types := make([]btf.Type, 0, len(names))
	for _, name := range names {
		types = append(types, &btf.Func{Name: name, Type: &btf.FuncProto{Return: &btf.Void{}}, Linkage: btf.StaticFunc})
	}

	builder, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatalf("NewBuilder() error = %v", err)
	}

	spec, err := builder.Spec()
	if err != nil {
		t.Fatalf("Spec() error = %v", err)
	}

	return spec
}

func TestVfioHooksResult(t *testing.T) {
	hooks := []string{"request_threaded_irq", "vfio_msihandler", "vfio_pci_set_irqs_ioctl"}
	vmlinux := btfSource{spec: functionsSpec(t, hooks[0])}
	module := btfSource{module: "vfio_pci_core", spec: functionsSpec(t, hooks[1:]...)}
	builtin := btfSource{spec: functionsSpec(t, hooks...)}

	tests := []struct {
		name    string
		sources []btfSource
		status  string
		detail  string
	}{
		{"built in", []btfSource{builtin}, statusOK, "VFIO functions found in vmlinux BTF"},
		{"module", []btfSource{vmlinux, module}, statusOK, "VFIO functions found in module BTF: vfio_pci_core"},
		{"module not loaded", []btfSource{vmlinux}, statusFail,
			"vfio_msihandler, vfio_pci_set_irqs_ioctl not found in kernel BTF, are the vfio modules loaded?"},
	}

	for _, tt := range tests {
		if r := vfioHooksResult(hooks, tt.sources); r.Status != tt.status || r.Detail != tt.detail {
			t.Errorf("%s: vfioHooksResult() = %+v, want %q, %q", tt.name, r, tt.status, tt.detail)
		}
	}
}

func TestHooksResult(t *testing.T) {
	const rm, uvm = "nvidia_unlocked_ioctl", "uvm_unlocked_ioctl_entry"

	tests := []struct {
		name   string
		hooks  []modhook.Status
		status string
		detail string
	}{
		{"driver not loaded", nil, statusWarn, "driver is not loaded, the agent waits for it"},
		{"no agent", []modhook.Status{{Function: rm, Expected: modhook.HookFentry}}, statusOK, rm + ": fentry expected"},
		{"in use", []modhook.Status{
			{Function: rm, Expected: modhook.HookFentry, InUse: modhook.HookFentry},
			{Function: uvm, Expected: modhook.HookKprobe, InUse: modhook.HookKprobe},
		}, statusOK, rm + ": fentry in use; " + uvm + ": kprobe in use"},
		{"idle", []modhook.Status{{Function: rm, Expected: modhook.HookFentry, InUse: modhook.HookKprobe}}, statusOK,
			rm + ": kprobe in use, fentry when the GPU is busy and the agent has SYS_ADMIN"},
		{"one handler missing", []modhook.Status{{Function: rm, Expected: modhook.HookKprobe}, {Function: uvm}}, statusWarn,
			rm + ": kprobe expected; " + uvm + " not found"},
		{"all handlers missing", []modhook.Status{{Function: rm}}, statusFail, rm + " not found"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := checkResult{Name: "nvidia hooks", Status: tt.status, Detail: tt.detail}
			if got := hooksResult("nvidia hooks", tt.hooks); got != want {
				t.Errorf("hooksResult() = %+v, want %+v", got, want)
			}
		})
	}
}

func TestOptionalCheck(t *testing.T) {
	tests := []struct {
		status   string
		optional bool
		want     string
	}{
		{statusFail, true, statusWarn},
		{statusFail, false, statusFail},
		{statusOK, true, statusOK},
		{statusWarn, true, statusWarn},
	}

	for _, tt := range tests {
		if got := optionalCheck(checkResult{Status: tt.status}, tt.optional).Status; got != tt.want {
			t.Errorf("optionalCheck(%q, %v) = %q, want %q", tt.status, tt.optional, got, tt.want)
		}
	}
}

func testPaths() discovery.Paths {
	return discovery.Paths{
		DriPath:   "/dev/dri",
		AccelPath: "/dev/accel",
	}
}

func TestCheckDevices(t *testing.T) {
	devices := []discovery.Device{
		{
			DriverName: "qaic",
			PciAddress: "0000:3b:00.0",
			NumaNode:   "1",
			Nodes:      []discovery.Node{{Major: 261, Minor: 0, Path: "/dev/accel/accel0"}},
		},
		{
			DriverName: "habanalabs",
			PciAddress: "0000:1a:00.0",
			NumaNode:   "0",
			Nodes:      []discovery.Node{{Major: 509, Minor: 0, Path: "/dev/accel/accel1"}},
		},
		{
			DriverName: "ast",
			PciAddress: "0000:02:00.0",
			NumaNode:   "-1",
			Nodes:      []discovery.Node{{Major: 226, Minor: 0, Path: "/dev/dri/card0"}},
		},
		{
			DriverName: "i915",
			PciAddress: "0000:00:02.0",
			NumaNode:   "-1",
			Nodes: []discovery.Node{
				{Major: 226, Minor: 1, Path: "/dev/dri/card1"},
				{Major: 226, Minor: 128, Path: "/dev/dri/renderD128"},
			},
		},
	}

	checks := checkDevices(devices, testPaths())
	if len(checks) != len(devices) {
		t.Fatalf("checkDevices() returned %d checks, want %d", len(checks), len(devices))
	}

	byAddress := make(map[string]deviceCheck, len(checks))
	for i, c := range checks {
		byAddress[c.Address] = c

		if i > 0 && checks[i-1].Address > c.Address {
			t.Errorf("checkDevices() not sorted by address: %s before %s", checks[i-1].Address, c.Address)
		}
	}

	tests := []struct {
		address      string
		vendor       string
		statusPrefix string
		nodes        string
	}{
		{"0000:3b:00.0", "qaic", statusOK, "261:0"},
		{"0000:1a:00.0", "habanalabs", statusWarn + ":", "509:0"},
		{"0000:02:00.0", "-", "no vendor", "226:0"},
		{"0000:00:02.0", "i915", statusOK, "226:1,226:128"},
	}

	for _, tt := range tests {
		c := byAddress[tt.address]

		if c.Vendor != tt.vendor {
			t.Errorf("%s: Vendor = %q, want %q", tt.address, c.Vendor, tt.vendor)
		}

		if !strings.HasPrefix(c.Status, tt.statusPrefix) {
			t.Errorf("%s: Status = %q, want prefix %q", tt.address, c.Status, tt.statusPrefix)
		}

		if c.Nodes != tt.nodes {
			t.Errorf("%s: Nodes = %q, want %q", tt.address, c.Nodes, tt.nodes)
		}
	}
}

func TestExpectedMajor(t *testing.T) {
	tests := []struct {
		path string
		want uint32
		ok   bool
	}{
		{"/dev/accel/accel0", accelMajor, true},
		{"/dev/dri/renderD128", driMajor, true},
		{"/dev/other/node", 0, false},
	}

	for _, tt := range tests {
		got, ok := expectedMajor(tt.path, testPaths())
		if got != tt.want || ok != tt.ok {
			t.Errorf("expectedMajor(%q) = %d, %v, want %d, %v", tt.path, got, ok, tt.want, tt.ok)
		}
	}
}

func TestSummarizeDevices(t *testing.T) {
	if got := summarizeDevices(nil).Status; got != statusWarn {
		t.Errorf("summarizeDevices(none) = %q, want %q", got, statusWarn)
	}

	unsupported := []deviceCheck{{Vendor: "-"}}
	if got := summarizeDevices(unsupported).Status; got != statusWarn {
		t.Errorf("summarizeDevices(unsupported) = %q, want %q", got, statusWarn)
	}

	r := summarizeDevices([]deviceCheck{{Vendor: "qaic"}, {Vendor: "-"}})
	if r.Status != statusOK {
		t.Errorf("summarizeDevices(mixed) = %q, want %q", r.Status, statusOK)
	}

	if r.Detail != "2 found, 1 supported" {
		t.Errorf("summarizeDevices(mixed).Detail = %q, want %q", r.Detail, "2 found, 1 supported")
	}
}

func TestPrintChecks(t *testing.T) {
	var buf bytes.Buffer
	printChecks(&buf, []checkResult{{Name: "kernel", Status: statusOK, Detail: "7.0.0"}})

	out := buf.String()
	for _, want := range []string{"CHECK", "STATUS", "kernel", "7.0.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("printChecks() output does not contain %q:\n%s", want, out)
		}
	}
}

func TestPrintDeviceChecks(t *testing.T) {
	var buf bytes.Buffer
	printDeviceChecks(&buf, nil)

	if !strings.Contains(buf.String(), "no DRM or accel devices found") {
		t.Errorf("printDeviceChecks(nil) = %q, want no devices message", buf.String())
	}

	buf.Reset()
	printDeviceChecks(&buf, []deviceCheck{{Driver: "qaic", Vendor: "qaic", Address: "0000:3b:00.0", Status: statusOK}})

	for _, want := range []string{"DRIVER", "qaic", "0000:3b:00.0"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("printDeviceChecks() output does not contain %q:\n%s", want, buf.String())
		}
	}
}

func TestCheckCommandRegistered(t *testing.T) {
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == "check" {
			return
		}
	}

	t.Fatal("check command is not registered on root")
}
