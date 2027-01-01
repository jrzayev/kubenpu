package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/jobtrace"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/lsm"
	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"github.com/jrzayev/kubenpu/pkg/podmap"
	"github.com/prometheus/client_golang/prometheus"
)

func gatherValues(t *testing.T, c *metrics.Collector) map[string]float64 {
	t.Helper()

	reg := prometheus.NewRegistry()
	reg.MustRegister(c)

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}

	values := make(map[string]float64)
	for _, family := range families {
		for _, m := range family.GetMetric() {
			labels := make([]string, 0, len(m.GetLabel()))
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}
			values[family.GetName()+"{"+strings.Join(labels, ",")+"}"] = m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}

	return values
}

const knownPodCgroup = 5

func newTestPipeline(info podmap.ContainerInfo, err error) *pipeline {
	return &pipeline{
		devices: map[deviceNode]deviceMeta{
			{major: 261, minor: 0}: {
				pciAddress: "0000:00:0b.0",
				vendor:     "ivpu",
			},
		},
		collector: metrics.NewCollector(),
		callerInfo: func(uint64, uint32, uint32) (podmap.ContainerInfo, error) {
			return info, err
		},
		containerInfo: func(cgroupID uint64, tgid uint32) (podmap.ContainerInfo, error) {
			return info, err
		},
		podInfo: func(cgroupID uint64) (podmap.ContainerInfo, bool) {
			return podmap.ContainerInfo{Namespace: "ns", PodName: "pod"}, cgroupID == knownPodCgroup
		},
		lookupErrors:  newRateLimitedLogger(time.Minute),
		accessDenials: newRateLimitedLogger(time.Minute),
		accessMode:    lsm.ModeEnforce,
	}
}

func TestPipelineRecords(t *testing.T) {
	p := newTestPipeline(podmap.ContainerInfo{Namespace: "ns", PodName: "pod", ContainerName: "app"}, nil)
	p.collector.SetTAIOffsetSource(func() (time.Duration, error) {
		return 0, nil
	})

	submit := loader.Event{Major: 261, Kind: uint8(hw.KindSubmit), Timestamp: 5 * uint64(time.Second)}
	p.handle(queueItem{ioctl: submit})

	failed := submit
	failed.Timestamp = 9 * uint64(time.Second)
	failed.Ret = -16
	p.handle(queueItem{ioctl: failed})

	p.handle(queueItem{ioctl: loader.Event{Major: 261, Kind: uint8(hw.KindAlloc), AllocBytes: 4096}})
	p.handle(queueItem{job: jobtrace.Event{Major: 261, DurationNs: uint64(2 * time.Second)}, isJob: true})

	got := gatherValues(t, p.collector)
	base := "container=app,device=0000:00:0b.0,"
	tail := "namespace=ns,pod=pod,vendor=ivpu}"

	want := map[string]float64{
		"kubenpu_ioctl_total{" + base + "kind=submit," + tail:                    2,
		"kubenpu_ioctl_errors_total{" + base + "errno=EBUSY,kind=submit," + tail: 1,
		"kubenpu_last_submit_timestamp_seconds{" + base + tail:                   5,
		"kubenpu_alloc_bytes_total{" + base + tail:                               4096,
		"kubenpu_job_inflight_seconds_total{" + base + tail:                      2,
		"kubenpu_jobs_total{" + base + tail:                                      1,
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %v, want %v", name, got[name], value)
		}
	}
}

func TestPipelineDrops(t *testing.T) {
	tests := []struct {
		name   string
		major  uint16
		err    error
		reason string
	}{
		{"unknown device", 226, nil, metrics.ReasonDeviceUnknown},
		{"not a pod", 261, fmt.Errorf("wrapped: %w", podmap.ErrNotPod), metrics.ReasonNotPod},
		{"not indexed", 261, podmap.ErrNotIndexed, metrics.ReasonNotIndexed},
		{"container not found", 261, podmap.ErrContainerNotFound, metrics.ReasonContainerNotFound},
		{"cri timeout", 261, errors.New("deadline exceeded"), metrics.ReasonLookupError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestPipeline(podmap.ContainerInfo{}, tt.err)
			p.handle(queueItem{ioctl: loader.Event{Major: tt.major, Kind: uint8(hw.KindSubmit)}})
			p.handle(queueItem{job: jobtrace.Event{Major: uint32(tt.major)}, isJob: true})

			got := gatherValues(t, p.collector)
			if value := got["kubenpu_events_dropped_total{reason="+tt.reason+"}"]; value != 2 {
				t.Errorf("dropped{reason=%s} = %v, want 2", tt.reason, value)
			}

			for name := range got {
				if strings.HasPrefix(name, "kubenpu_ioctl") || strings.HasPrefix(name, "kubenpu_job") {
					t.Errorf("metric %s is present, want absent", name)
				}
			}
		})
	}
}

func TestPipelineCaller(t *testing.T) {
	type caller struct {
		cgroupID       uint64
		tgid, commHash uint32
	}

	p := newTestPipeline(podmap.ContainerInfo{}, nil)

	var got caller
	p.callerInfo = func(cgroupID uint64, tgid, commHash uint32) (podmap.ContainerInfo, error) {
		got = caller{cgroupID, tgid, commHash}
		return podmap.ContainerInfo{}, nil
	}

	tests := map[string]struct {
		item queueItem
		want caller
	}{
		"ioctl": {queueItem{ioctl: loader.Event{Major: 261, CgroupID: 7, TGID: 42, CommHash: 9}}, caller{7, 42, 9}},
		"job":   {queueItem{job: jobtrace.Event{Major: 261, CgroupID: 8, TGID: 43}, isJob: true}, caller{8, 43, 0}},
	}

	for name, tt := range tests {
		p.handle(tt.item)
		if got != tt.want {
			t.Errorf("%s: callerInfo() called with %+v, want %+v", name, got, tt.want)
		}
	}
}

func TestPipelineOpenAtStart(t *testing.T) {
	const name = "kubenpu_device_open_at_start{container=app,device=0000:00:0b.0,namespace=ns,pod=pod,vendor=ivpu}"
	item := queueItem{open: openfiles.Holder{Major: 261, TGID: 42}, isOpen: true}

	p := newTestPipeline(podmap.ContainerInfo{Namespace: "ns", PodName: "pod", ContainerName: "app"}, nil)
	p.handle(item)
	if got := gatherValues(t, p.collector)[name]; got != 1 {
		t.Errorf("%s = %v, want 1", name, got)
	}

	p = newTestPipeline(podmap.ContainerInfo{}, podmap.ErrNotPod)
	p.handle(item)
	got := gatherValues(t, p.collector)
	if value := got["kubenpu_events_dropped_total{reason="+metrics.ReasonNotPod+"}"]; value != 0 {
		t.Errorf("dropped{reason=%s} = %v, want 0", metrics.ReasonNotPod, value)
	}
	if _, ok := got[name]; ok {
		t.Errorf("metric %s is present, want absent", name)
	}
}

func TestPipelineAccess(t *testing.T) {
	const tail = ",device=0000:00:0b.0,mode=enforce,namespace=ns,pod=pod,vendor=ivpu}"
	app := podmap.ContainerInfo{Namespace: "ns", PodName: "pod", ContainerName: "app"}

	tests := []struct {
		name string
		pod  uint64
		info podmap.ContainerInfo
		err  error
		want string
	}{
		{"container found", knownPodCgroup, app, nil, "kubenpu_access_denied_total{container=app" + tail},
		{"container of an unknown pod found", 0, app, nil, "kubenpu_access_denied_total{container=app" + tail},
		{"cgroup gone", knownPodCgroup, podmap.ContainerInfo{}, podmap.ErrNotIndexed, "kubenpu_access_denied_total{container=" + tail},
		{"container gone", knownPodCgroup, podmap.ContainerInfo{}, podmap.ErrContainerNotFound, "kubenpu_access_denied_total{container=" + tail},
		{"cri timeout", knownPodCgroup, podmap.ContainerInfo{}, errors.New("deadline exceeded"), "kubenpu_access_denied_total{container=" + tail},
		{"cgroup of an unknown pod gone", 0, podmap.ContainerInfo{}, podmap.ErrNotIndexed,
			"kubenpu_events_dropped_total{reason=" + metrics.ReasonNotIndexed + "}"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestPipeline(tt.info, tt.err)
			p.collector.SetAccessPolicyMode(p.accessMode)

			event := lsm.Event{PodCgroupID: tt.pod, Major: 261, TGID: 42, Known: tt.pod != 0}
			for range 2 {
				p.handle(queueItem{access: event, isAccess: true})
			}

			got := gatherValues(t, p.collector)
			if got[tt.want] != 2 {
				t.Errorf("%s = %v, want 2", tt.want, got[tt.want])
			}

			total := 0.0
			for name, value := range got {
				if strings.HasPrefix(name, "kubenpu_access_denied") || strings.HasPrefix(name, "kubenpu_events_dropped") {
					total += value
				}
			}
			if total != 2 {
				t.Errorf("denied and dropped = %v, want each of 2 denials counted once", total)
			}
		})
	}
}

func TestAccessDenial(t *testing.T) {
	event := lsm.Event{CgroupID: 7, TGID: 42, Major: 261, Known: true}
	target := metrics.Target{
		Container: metrics.Container{Namespace: "ns", Pod: "pod", Name: "app"},
		Device:    "0000:00:0b.0",
		Vendor:    "ivpu",
	}

	tests := []struct {
		resolved bool
		mode     string
		want     string
	}{
		{true, lsm.ModeEnforce, "lsm: denied open of device 0000:00:0b.0 (ivpu) by ns/pod/app: tgid=42 known=true mode=enforce"},
		{true, lsm.ModeAudit, "lsm: would deny open of device 0000:00:0b.0 (ivpu) by ns/pod/app: tgid=42 known=true mode=audit"},
		{false, lsm.ModeEnforce, "lsm: denied open of device 261:0 by cgroup 7: tgid=42 known=true mode=enforce"},
	}

	for _, tt := range tests {
		if got := accessDenial(event, target, tt.resolved, tt.mode).Error(); got != tt.want {
			t.Errorf("accessDenial() = %q, want %q", got, tt.want)
		}
	}

	target.Container.Name = ""
	want := "lsm: denied open of device 0000:00:0b.0 (ivpu) by ns/pod: tgid=42 known=true mode=enforce"
	if got := accessDenial(event, target, true, lsm.ModeEnforce).Error(); got != want {
		t.Errorf("accessDenial() without a container = %q, want %q", got, want)
	}
}

func TestUnprotectedDevices(t *testing.T) {
	root := t.TempDir()
	for path, dev := range map[string]string{
		"drm/card0":          "226:0\n",
		"drm/card0-HDMI-A-1": "",
		"drm/renderD128":     "226:128\n",
		"accel/accel0":       "261:0\n",
	} {
		if err := os.MkdirAll(filepath.Join(root, path), 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}
		if dev == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(root, path, "dev"), []byte(dev), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}

	devices := map[deviceNode]deviceMeta{{major: 226, minor: 0}: {}, {major: 226, minor: 128}: {}}
	sysfs := []string{filepath.Join(root, "drm"), filepath.Join(root, "accel"), filepath.Join(root, "missing")}

	if got := unprotectedDevices(devices, sysfs...); !slices.Equal(got, []string{"accel0"}) {
		t.Errorf("unprotectedDevices() = %v, want [accel0]", got)
	}

	devices[deviceNode{major: 261, minor: 0}] = deviceMeta{}
	if got := unprotectedDevices(devices, sysfs...); len(got) != 0 {
		t.Errorf("unprotectedDevices() with every device found = %v, want none", got)
	}
}

func TestUniqueHolders(t *testing.T) {
	devices := map[deviceNode]deviceMeta{
		{major: 226, minor: 0}:   {pciAddress: "a"},
		{major: 226, minor: 128}: {pciAddress: "a"},
		{major: 261, minor: 0}:   {pciAddress: "b"},
	}

	got := uniqueHolders([]openfiles.Holder{
		{TGID: 1, Major: 226, Minor: 0},
		{TGID: 1, Major: 226, Minor: 128},
		{TGID: 1, Major: 261, Minor: 0},
		{TGID: 2, Major: 226, Minor: 128},
		{TGID: 2, Major: 1, Minor: 3},
	}, devices)

	want := []openfiles.Holder{
		{TGID: 1, Major: 226, Minor: 0},
		{TGID: 1, Major: 261, Minor: 0},
		{TGID: 2, Major: 226, Minor: 128},
	}
	if !slices.Equal(got, want) {
		t.Errorf("uniqueHolders() = %+v, want %+v", got, want)
	}
}

func TestSumSources(t *testing.T) {
	value := func(v uint64, err error) func() (uint64, error) {
		return func() (uint64, error) {
			return v, err
		}
	}

	got, err := sumSources([]func() (uint64, error){value(2, nil), value(3, nil)})()
	if got != 5 || err != nil {
		t.Errorf("sumSources() = %d, %v, want 5, nil", got, err)
	}

	if _, err = sumSources([]func() (uint64, error){value(2, nil), value(0, errors.New("failed"))})(); err == nil {
		t.Error("sumSources() error = nil, want error")
	}
}

func TestErrnoName(t *testing.T) {
	tests := map[int32]string{
		0:     "",
		1:     "",
		-22:   "EINVAL",
		-62:   "ETIME",
		-110:  "ETIMEDOUT",
		-512:  "ERESTARTSYS",
		-4000: errnoOther,
	}

	for ret, want := range tests {
		if got := errnoName(ret); got != want {
			t.Errorf("errnoName(%d) = %q, want %q", ret, got, want)
		}
	}
}

func TestTAIOffset(t *testing.T) {
	offset, err := taiOffset()
	if err != nil {
		t.Fatalf("taiOffset() error = %v", err)
	}

	if offset < 0 || offset > time.Minute {
		t.Errorf("taiOffset() = %v, want between 0 and 1m", offset)
	}
}

func TestPruneOnce(t *testing.T) {
	p := newTestPipeline(podmap.ContainerInfo{Namespace: "ns", PodName: "pod", ContainerName: "app"}, nil)
	p.handle(queueItem{ioctl: loader.Event{Major: 261, Kind: uint8(hw.KindSubmit)}})

	failing := func() (map[podmap.ContainerInfo]struct{}, error) {
		return nil, errors.New("cri down")
	}
	empty := func() (map[podmap.ContainerInfo]struct{}, error) {
		return nil, nil
	}
	count := func() int {
		n := 0
		for name := range gatherValues(t, p.collector) {
			if strings.HasPrefix(name, "kubenpu_ioctl_total") {
				n++
			}
		}
		return n
	}

	now := time.Unix(1000, 0)
	for i := range 3 {
		if err := pruneOnce(p.collector, failing, now.Add(time.Duration(i)*time.Hour)); err == nil {
			t.Error("pruneOnce() error = nil, want error")
		}
	}
	if got := count(); got != 1 {
		t.Errorf("series after CRI errors = %d, want 1", got)
	}

	for _, at := range []time.Time{now, now.Add(seriesRetention)} {
		if err := pruneOnce(p.collector, empty, at); err != nil {
			t.Fatalf("pruneOnce() error = %v", err)
		}
	}
	if got := count(); got != 0 {
		t.Errorf("series after retention = %d, want 0", got)
	}
}

func TestPruneAccessWithoutContainer(t *testing.T) {
	p := newTestPipeline(podmap.ContainerInfo{}, podmap.ErrNotIndexed)
	p.collector.SetAccessPolicyMode(p.accessMode)
	p.handle(queueItem{access: lsm.Event{PodCgroupID: knownPodCgroup, Major: 261}, isAccess: true})

	const name = "kubenpu_access_denied_total{container=,device=0000:00:0b.0,mode=enforce,namespace=ns,pod=pod,vendor=ivpu}"
	live := map[podmap.ContainerInfo]struct{}{{Namespace: "ns", PodName: "pod", ContainerName: "app"}: {}}
	other := map[podmap.ContainerInfo]struct{}{{Namespace: "ns", PodName: "other", ContainerName: "app"}: {}}

	start := time.Unix(1000, 0)
	steps := []struct {
		name       string
		containers map[podmap.ContainerInfo]struct{}
		at         time.Time
		want       float64
	}{
		{"pod is running", live, start, 1},
		{"pod still runs after the retention", live, start.Add(2 * seriesRetention), 1},
		{"pod is gone", other, start.Add(3 * seriesRetention), 1},
		{"pod is gone for the retention", other, start.Add(4 * seriesRetention), 0},
	}

	for _, step := range steps {
		list := func() (map[podmap.ContainerInfo]struct{}, error) { return step.containers, nil }
		if err := pruneOnce(p.collector, list, step.at); err != nil {
			t.Fatalf("pruneOnce() error = %v", err)
		}
		if got := gatherValues(t, p.collector)[name]; got != step.want {
			t.Errorf("%s: %s = %v, want %v", step.name, name, got, step.want)
		}
	}
}

type fakeStatsVendor struct {
	hw.Vendor
	reads int
	err   error
}

func (f *fakeStatsVendor) Name() string {
	return "fake"
}

func (f *fakeStatsVendor) DeviceStats(discovery.Device) (hw.Stats, error) {
	f.reads++
	return hw.Stats{BusyNs: 1000, HasBusy: true}, f.err
}

func TestDeviceStatsReader(t *testing.T) {
	ok := &fakeStatsVendor{}
	unsupported := &fakeStatsVendor{err: hw.ErrNotSupported}
	failing := &fakeStatsVendor{err: errors.New("read failed")}

	r := newDeviceStatsReader()
	for _, device := range []statsDevice{
		{device: discovery.Device{PciAddress: "a"}, vendor: failing},
		{device: discovery.Device{PciAddress: "b"}, vendor: unsupported},
		{device: discovery.Device{PciAddress: "c"}, vendor: failing},
		{device: discovery.Device{PciAddress: "a"}, vendor: ok},
	} {
		r.add(device)
	}

	for range 2 {
		got := r.Read()
		if len(got) != 1 || got[0].Device != "a" || got[0].Busy != time.Microsecond || !got[0].HasBusy {
			t.Errorf("Read() = %+v, want one entry for device a", got)
		}
	}

	if ok.reads != 1 {
		t.Errorf("DeviceStats() called %d times, want 1", ok.reads)
	}
}
