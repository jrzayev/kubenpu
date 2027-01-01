package metrics

import (
	"errors"
	"math"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func gather(t *testing.T, c *Collector) map[string]float64 {
	t.Helper()

	reg := prometheus.NewRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}

	result := make(map[string]float64)
	for _, family := range families {
		for _, m := range family.GetMetric() {
			labels := make([]string, 0, len(m.GetLabel()))
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}

			name := family.GetName() + "{" + strings.Join(labels, ",") + "}"
			if h := m.GetHistogram(); h != nil {
				result[name+"_count"] = float64(h.GetSampleCount())
				result[name+"_sum"] = h.GetSampleSum()
				for _, b := range h.GetBucket() {
					result[name+"_le_"+strconv.FormatFloat(b.GetUpperBound(), 'g', -1, 64)] = float64(b.GetCumulativeCount())
				}
				continue
			}

			result[name] = m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}

	return result
}

func assertMetric(t *testing.T, got map[string]float64, name string, want float64) {
	t.Helper()

	value, ok := got[name]
	if !ok {
		t.Errorf("metric %s is missing", name)
		return
	}

	if math.Abs(value-want) > 1e-9 {
		t.Errorf("metric %s = %v, want %v", name, value, want)
	}
}

func assertNoMetric(t *testing.T, got map[string]float64, prefix string) {
	t.Helper()

	for name := range got {
		if strings.HasPrefix(name, prefix) {
			t.Errorf("metric %s is present, want absent", name)
		}
	}
}

func TestNewCollectorInitialState(t *testing.T) {
	got := gather(t, NewCollector())

	for _, reason := range dropReasons {
		assertMetric(t, got, "kubenpu_events_dropped_total{reason="+reason+"}", 0)
	}

	assertMetric(t, got, "kubenpu_cgroup_index_rebuilds_total{}", 0)
	assertNoMetric(t, got, "kubenpu_ioctl_")
	assertNoMetric(t, got, "kubenpu_alloc_bytes_total")
	assertNoMetric(t, got, "kubenpu_last_submit_timestamp_seconds")
	assertNoMetric(t, got, "kubenpu_job_inflight_seconds_total")
	assertNoMetric(t, got, "kubenpu_device_")
	assertNoMetric(t, got, "kubenpu_dma_")
	assertNoMetric(t, got, "kubenpu_interrupts_")
	assertNoMetric(t, got, "kubenpu_sched_ext")
	assertNoMetric(t, got, "kubenpu_access_")
	assertNoMetric(t, got, "kubenpu_events_dropped_total{reason="+ReasonRingbufFull+"}")
}

func testTarget(pod string) Target {
	return Target{
		Container: Container{Namespace: "default", Pod: pod, Name: "app"},
		Device:    "0000:00:02.0",
		Vendor:    "i915",
	}
}

func TestRecordIoctl(t *testing.T) {
	c := NewCollector()
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "submit"})
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "submit"})
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "wait"})

	got := gather(t, c)

	assertMetric(t, got,
		"kubenpu_ioctl_total{container=app,device=0000:00:02.0,kind=submit,namespace=default,pod=pod-a,vendor=i915}", 2)
	assertMetric(t, got,
		"kubenpu_ioctl_total{container=app,device=0000:00:02.0,kind=wait,namespace=default,pod=pod-a,vendor=i915}", 1)
}

func TestIncEventsDropped(t *testing.T) {
	c := NewCollector()
	c.IncEventsDropped(ReasonNotIndexed)
	c.IncEventsDropped(ReasonNotIndexed)
	c.IncEventsDropped(ReasonNotPod)

	got := gather(t, c)

	assertMetric(t, got, "kubenpu_events_dropped_total{reason=not_indexed}", 2)
	assertMetric(t, got, "kubenpu_events_dropped_total{reason=not_pod}", 1)
	assertMetric(t, got, "kubenpu_events_dropped_total{reason=device_unknown}", 0)
}

func TestSetDeviceInfo(t *testing.T) {
	c := NewCollector()
	c.SetDeviceInfo("0000:00:02.0", "i915", "i915", "8086:5917", "0")
	c.SetDeviceInfo("0000:00:02.0", "i915", "i915", "8086:5917", "0")

	got := gather(t, c)

	assertMetric(t, got,
		"kubenpu_device_info{device=0000:00:02.0,driver=i915,numa_node=0,pci_id=8086:5917,vendor=i915}", 1)

	count := 0
	for name := range got {
		if strings.HasPrefix(name, "kubenpu_device_info") {
			count++
		}
	}

	if count != 1 {
		t.Errorf("kubenpu_device_info series = %d, want 1", count)
	}
}

func TestKernelDroppedSource(t *testing.T) {
	t.Run("value is exported as ringbuf_full", func(t *testing.T) {
		c := NewCollector()
		c.SetKernelDroppedSource(func() (uint64, error) {
			return 7, nil
		})

		assertMetric(t, gather(t, c), "kubenpu_events_dropped_total{reason=ringbuf_full}", 7)
	})

	t.Run("error skips ringbuf_full", func(t *testing.T) {
		c := NewCollector()
		c.SetKernelDroppedSource(func() (uint64, error) {
			return 0, errors.New("map read failed")
		})

		assertNoMetric(t, gather(t, c), "kubenpu_events_dropped_total{reason=ringbuf_full}")
	})
}

func TestKernelSkippedSource(t *testing.T) {
	c := NewCollector()
	assertNoMetric(t, gather(t, c), "kubenpu_events_dropped_total{reason=program_skipped}")

	c.SetKernelSkippedSource(func() (uint64, error) {
		return 9, nil
	})
	assertMetric(t, gather(t, c), "kubenpu_events_dropped_total{reason=program_skipped}", 9)

	c.SetKernelSkippedSource(func() (uint64, error) {
		return 0, errors.New("stats failed")
	})
	assertNoMetric(t, gather(t, c), "kubenpu_events_dropped_total{reason=program_skipped}")
}

func TestCgroupIndexRebuildsSource(t *testing.T) {
	c := NewCollector()
	c.SetCgroupIndexRebuildsSource(func() uint64 {
		return 3
	})

	assertMetric(t, gather(t, c), "kubenpu_cgroup_index_rebuilds_total{}", 3)
}

func TestAccessPolicy(t *testing.T) {
	const denied = "kubenpu_access_denied_total{container=app,device=0000:00:02.0,mode=enforce,namespace=default,pod=pod-a,vendor=i915}"

	c := NewCollector()
	c.SetAccessPolicyMode("enforce")

	got := gather(t, c)
	assertMetric(t, got, "kubenpu_access_policy_info{mode=enforce}", 1)
	assertNoMetric(t, got, "kubenpu_access_denied_total")

	c.RecordAccessDenied(testTarget("pod-a"))
	c.RecordAccessDenied(testTarget("pod-a"))
	assertMetric(t, gather(t, c), denied, 2)

	now := time.Unix(1000, 0)
	c.PruneContainers(nil, now, time.Minute)
	assertMetric(t, gather(t, c), denied, 2)

	c.PruneContainers(nil, now.Add(time.Minute), time.Minute)
	got = gather(t, c)
	assertNoMetric(t, got, "kubenpu_access_denied_total")
	assertMetric(t, got, "kubenpu_access_policy_info{mode=enforce}", 1)
}

func TestSchedExtSource(t *testing.T) {
	t.Run("enabled exports events", func(t *testing.T) {
		c := NewCollector()
		c.SetSchedExtSource(func() (bool, map[string]uint64) {
			return true, map[string]uint64{"hint_idle": 5, "steal": 2}
		})

		got := gather(t, c)

		assertMetric(t, got, "kubenpu_sched_ext_enabled{}", 1)
		assertMetric(t, got, "kubenpu_sched_ext_events_total{event=hint_idle}", 5)
		assertMetric(t, got, "kubenpu_sched_ext_events_total{event=steal}", 2)
	})

	t.Run("disabled exports zero and no events", func(t *testing.T) {
		c := NewCollector()
		c.SetSchedExtSource(func() (bool, map[string]uint64) {
			return false, nil
		})

		got := gather(t, c)

		assertMetric(t, got, "kubenpu_sched_ext_enabled{}", 0)
		assertNoMetric(t, got, "kubenpu_sched_ext_events_total")
	})
}

func TestDescribe(t *testing.T) {
	ch := make(chan *prometheus.Desc, 32)
	NewCollector().Describe(ch)
	close(ch)

	count := 0
	for range ch {
		count++
	}

	if count != 23 {
		t.Errorf("Describe() sent %d descriptors, want 23", count)
	}
}

const (
	podALabels     = "container=app,device=0000:00:02.0,namespace=default,pod=pod-a,vendor=i915"
	podAWaitLabels = "container=app,device=0000:00:02.0,kind=wait,namespace=default,pod=pod-a,vendor=i915"
)

func TestIoctlDuration(t *testing.T) {
	c := NewCollector()
	for _, d := range []time.Duration{10 * time.Microsecond, 20 * time.Microsecond, time.Second, 10 * time.Second} {
		c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "wait", Duration: d})
	}

	got := gather(t, c)
	name := "kubenpu_ioctl_duration_seconds{" + podAWaitLabels + "}"

	assertMetric(t, got, name+"_count", 4)
	assertMetric(t, got, name+"_sum", 11.00003)
	assertMetric(t, got, name+"_le_1e-05", 1)
	assertMetric(t, got, name+"_le_0.0001", 2)
	assertMetric(t, got, name+"_le_0.5", 2)
	assertMetric(t, got, name+"_le_1", 3)
	assertMetric(t, got, name+"_le_5", 3)
}

func TestIoctlErrors(t *testing.T) {
	c := NewCollector()
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "wait"})
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "wait", Errno: "ETIMEDOUT"})
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "wait", Errno: "ETIMEDOUT"})
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "wait", Errno: "EINVAL"})

	got := gather(t, c)
	prefix := "kubenpu_ioctl_errors_total{container=app,device=0000:00:02.0,errno="
	suffix := ",kind=wait,namespace=default,pod=pod-a,vendor=i915}"

	assertMetric(t, got, "kubenpu_ioctl_total{"+podAWaitLabels+"}", 4)
	assertMetric(t, got, prefix+"ETIMEDOUT"+suffix, 2)
	assertMetric(t, got, prefix+"EINVAL"+suffix, 1)
}

func TestAllocBytes(t *testing.T) {
	c := NewCollector()
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "alloc", AllocBytes: 4096})
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "alloc", AllocBytes: 8192})
	c.RecordIoctl(testTarget("pod-b"), IoctlCall{Kind: "alloc"})

	got := gather(t, c)

	assertMetric(t, got, "kubenpu_alloc_bytes_total{"+podALabels+"}", 12288)
	assertNoMetric(t, got, "kubenpu_alloc_bytes_total{"+strings.Replace(podALabels, "pod-a", "pod-b", 1))
}

func TestLastSubmit(t *testing.T) {
	c := NewCollector()
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "submit", SubmitTAI: 1037 * uint64(time.Second)})
	c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "submit", SubmitTAI: 1036 * uint64(time.Second)})

	assertNoMetric(t, gather(t, c), "kubenpu_last_submit_timestamp_seconds")

	c.SetTAIOffsetSource(func() (time.Duration, error) {
		return 37 * time.Second, nil
	})
	assertMetric(t, gather(t, c), "kubenpu_last_submit_timestamp_seconds{"+podALabels+"}", 1000)

	c.SetTAIOffsetSource(func() (time.Duration, error) {
		return 0, errors.New("clock failed")
	})
	assertNoMetric(t, gather(t, c), "kubenpu_last_submit_timestamp_seconds")
}

func TestRecordJob(t *testing.T) {
	c := NewCollector()
	c.RecordJob(testTarget("pod-a"), time.Second)
	c.RecordJob(testTarget("pod-a"), 500*time.Millisecond)

	assertMetric(t, gather(t, c), "kubenpu_job_inflight_seconds_total{"+podALabels+"}", 1.5)
	assertMetric(t, gather(t, c), "kubenpu_jobs_total{"+podALabels+"}", 2)
}

func TestRecordOpenAtStart(t *testing.T) {
	c := NewCollector()
	c.RecordOpenAtStart(testTarget("pod-a"))
	c.RecordOpenAtStart(testTarget("pod-a"))

	got := gather(t, c)
	assertMetric(t, got, "kubenpu_device_open_at_start{"+podALabels+"}", 2)
	assertNoMetric(t, got, "kubenpu_ioctl_total")
	assertNoMetric(t, got, "kubenpu_jobs_total")
}

func TestDeviceStats(t *testing.T) {
	c := NewCollector()
	c.SetDeviceStatsSource(func() []DeviceStats {
		return []DeviceStats{
			{Device: "a", Vendor: "ivpu", Busy: 1500 * time.Millisecond, HasBusy: true},
			{Device: "b", Vendor: "amdgpu", MemoryUsedBytes: 0, HasMemoryUsed: true},
		}
	})

	got := gather(t, c)

	assertMetric(t, got, "kubenpu_device_busy_seconds_total{device=a,vendor=ivpu}", 1.5)
	assertMetric(t, got, "kubenpu_device_memory_used_bytes{device=b,vendor=amdgpu}", 0)
	assertNoMetric(t, got, "kubenpu_device_busy_seconds_total{device=b")
	assertNoMetric(t, got, "kubenpu_device_memory_used_bytes{device=a")
}

func TestVfioMetrics(t *testing.T) {
	const (
		labels     = "{container=app,device=0000:00:02.0,namespace=default,pod=pod-a,vendor=i915}"
		interrupts = "kubenpu_interrupts_total{container=app,device=0000:00:02.0,namespace=default,pod=pod-a,vector="
	)

	assertInterrupts := func(got map[string]float64) {
		t.Helper()

		assertMetric(t, got, interrupts+"1,vendor=i915}", 7)
		assertMetric(t, got, interrupts+"37,vendor=i915}", 2)
		assertMetric(t, got, interrupts+"unknown,vendor=i915}", 5)
		assertNoMetric(t, got, interrupts+"2,")
	}

	c := NewCollector()
	target := testTarget("pod-a")
	c.SetOpenDevices(map[Target]uint64{target: 2})
	c.SetDMAMapped(map[DMATarget]uint64{{Container: target.Container, Vendor: "tpu"}: 4096})
	c.RecordInterrupts(target, "1", 3)
	c.RecordInterrupts(target, "37", 2)
	c.RecordInterrupts(target, "1", 4)
	c.RecordInterrupts(target, "unknown", 5)
	c.RecordInterrupts(target, "2", 0)

	got := gather(t, c)
	assertMetric(t, got, "kubenpu_device_open"+labels, 2)
	assertMetric(t, got, "kubenpu_dma_mapped_bytes{container=app,namespace=default,pod=pod-a,vendor=tpu}", 4096)
	assertInterrupts(got)

	c.SetOpenDevices(nil)
	c.SetDMAMapped(nil)

	got = gather(t, c)
	assertNoMetric(t, got, "kubenpu_device_open")
	assertNoMetric(t, got, "kubenpu_dma_mapped_bytes")
	assertInterrupts(got)
}

func TestGPUMemory(t *testing.T) {
	const prefix = "kubenpu_gpu_memory_allocated_bytes{container=app,device="
	const nvidiaName = prefix + ",namespace=default,pod=pod-a,vendor=nvidia}"
	const amdName = prefix + "0000:01:00.0,namespace=default,pod=pod-a,vendor=amdgpu}"

	c := NewCollector()
	assertNoMetric(t, gather(t, c), prefix)

	container := testTarget("pod-a").Container
	nvidia := Target{Container: container, Vendor: "nvidia"}
	amd := Target{Container: container, Device: "0000:01:00.0", Vendor: "amdgpu"}
	c.SetGPUMemory("nvidia", map[Target]uint64{nvidia: 4096})
	c.SetGPUMemory("amdgpu", map[Target]uint64{amd: 8192})
	assertMetric(t, gather(t, c), nvidiaName, 4096)
	assertMetric(t, gather(t, c), amdName, 8192)

	c.SetGPUMemory("nvidia", map[Target]uint64{nvidia: 0})
	c.SetGPUMemory("amdgpu", nil)
	assertMetric(t, gather(t, c), nvidiaName, 0)
	assertNoMetric(t, gather(t, c), amdName)

	c.SetGPUMemory("nvidia", nil)
	assertNoMetric(t, gather(t, c), prefix)
}

func TestComputeUnits(t *testing.T) {
	const busy = "kubenpu_gpu_compute_units_busy{container=app,device=0000:01:00.0,namespace=default,pod=pod-a,vendor=amdgpu}"
	const total = "kubenpu_gpu_compute_units{device=0000:01:00.0,vendor=amdgpu}"

	c := NewCollector()
	assertNoMetric(t, gather(t, c), "kubenpu_gpu_compute_units")

	target := Target{Container: testTarget("pod-a").Container, Device: "0000:01:00.0", Vendor: "amdgpu"}
	c.SetComputeUnits(map[Target]uint64{target: 12}, map[GPU]uint64{{Device: "0000:01:00.0", Vendor: "amdgpu"}: 304})
	assertMetric(t, gather(t, c), busy, 12)
	assertMetric(t, gather(t, c), total, 304)

	c.SetComputeUnits(map[Target]uint64{target: 0}, nil)
	assertMetric(t, gather(t, c), busy, 0)
	assertNoMetric(t, gather(t, c), total)

	c.SetComputeUnits(nil, nil)
	assertNoMetric(t, gather(t, c), "kubenpu_gpu_compute_units")
}

func TestUnreadableCallsSource(t *testing.T) {
	const name = "kubenpu_events_dropped_total{reason=user_memory_unreadable}"

	c := NewCollector()
	assertNoMetric(t, gather(t, c), name)

	c.SetUnreadableCallsSource(func() (uint64, error) { return 3, nil })
	assertMetric(t, gather(t, c), name, 3)

	c.SetUnreadableCallsSource(func() (uint64, error) { return 0, errors.New("map closed") })
	assertNoMetric(t, gather(t, c), name)
}

func TestSetDeviceInfoAgain(t *testing.T) {
	c := NewCollector()
	c.SetDeviceInfo("0000:65:00.0", "nvidia", "nvidia", "10DE:27B8", "0")
	c.SetDeviceInfo("0000:66:00.0", "nvidia", "nvidia", "10DE:27B8", "0")
	c.SetDeviceInfo("0000:65:00.0", "nvidia", "nvidia_rs", "10DE:27B8", "0")

	got := gather(t, c)
	assertMetric(t, got, "kubenpu_device_info{device=0000:65:00.0,driver=nvidia_rs,numa_node=0,pci_id=10DE:27B8,vendor=nvidia}", 1)
	assertMetric(t, got, "kubenpu_device_info{device=0000:66:00.0,driver=nvidia,numa_node=0,pci_id=10DE:27B8,vendor=nvidia}", 1)
	assertNoMetric(t, got, "kubenpu_device_info{device=0000:65:00.0,driver=nvidia,")
}

func TestPruneContainers(t *testing.T) {
	const retention = 5 * time.Minute
	start := time.Unix(1000, 0)
	podA := "kubenpu_ioctl_total{container=app,device=0000:00:02.0,kind=submit,namespace=default,pod=pod-a,vendor=i915}"
	podB := strings.Replace(podA, "pod-a", "pod-b", 1)
	live := map[Container]struct{}{testTarget("pod-b").Container: {}}

	newCollector := func() *Collector {
		c := NewCollector()
		c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "submit"})
		c.RecordIoctl(testTarget("pod-b"), IoctlCall{Kind: "submit"})
		second := testTarget("pod-a")
		second.Device = "0000:00:03.0"
		c.RecordIoctl(second, IoctlCall{Kind: "submit"})
		return c
	}

	t.Run("gone container is removed after retention", func(t *testing.T) {
		c := newCollector()

		c.PruneContainers(live, start, retention)
		c.PruneContainers(live, start.Add(retention-time.Second), retention)
		assertMetric(t, gather(t, c), podA, 1)

		c.PruneContainers(live, start.Add(retention), retention)
		got := gather(t, c)
		assertMetric(t, got, podB, 1)
		for name := range got {
			if strings.Contains(name, "pod=pod-a") {
				t.Errorf("metric %s is present, want absent", name)
			}
		}

		if len(c.absentSince) != 0 {
			t.Errorf("absentSince has %d entries, want 0", len(c.absentSince))
		}
	})

	t.Run("container seen again is kept", func(t *testing.T) {
		c := newCollector()
		both := map[Container]struct{}{
			testTarget("pod-a").Container: {},
			testTarget("pod-b").Container: {},
		}

		c.PruneContainers(live, start, retention)
		c.PruneContainers(both, start.Add(time.Minute), retention)
		c.PruneContainers(live, start.Add(retention), retention)

		assertMetric(t, gather(t, c), podA, 1)
	})

	t.Run("new activity restarts retention", func(t *testing.T) {
		c := newCollector()

		c.PruneContainers(live, start, retention)
		c.RecordIoctl(testTarget("pod-a"), IoctlCall{Kind: "submit"})
		c.PruneContainers(live, start.Add(retention), retention)

		assertMetric(t, gather(t, c), podA, 2)
	})
}

func TestPruneContainersReleasesMemory(t *testing.T) {
	const limit = 1 << 20
	c := NewCollector()
	now := time.Unix(1000, 0)

	before := liveHeap()
	for i := range 100_000 {
		c.RecordIoctl(testTarget("pod-"+strconv.Itoa(i)), IoctlCall{Kind: "submit"})
	}
	if used := liveHeap() - before; used < 10*limit {
		t.Fatalf("100000 containers use %d bytes, want at least %d", used, 10*limit)
	}

	for range 3 {
		c.PruneContainers(nil, now, time.Minute)
		now = now.Add(time.Minute)
	}
	if left := liveHeap() - before; left > limit {
		t.Errorf("%d bytes are left after all containers are gone, want at most %d", left, limit)
	}
	runtime.KeepAlive(c)
}

func liveHeap() int64 {
	runtime.GC()

	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}
