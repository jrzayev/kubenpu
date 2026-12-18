package metrics

import (
	"errors"
	"strings"
	"testing"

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

	if value != want {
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
	assertNoMetric(t, got, "kubenpu_ioctl_total")
	assertNoMetric(t, got, "kubenpu_device_info")
	assertNoMetric(t, got, "kubenpu_sched_ext")
	assertNoMetric(t, got, "kubenpu_events_dropped_total{reason="+ReasonRingbufFull+"}")
}

func TestIncIoctl(t *testing.T) {
	c := NewCollector()
	c.IncIoctl("default", "pod-a", "app", "0000:00:02.0", "i915", "submit")
	c.IncIoctl("default", "pod-a", "app", "0000:00:02.0", "i915", "submit")
	c.IncIoctl("default", "pod-a", "app", "0000:00:02.0", "i915", "wait")

	got := gather(t, c)

	assertMetric(t, got,
		"kubenpu_ioctl_total{container=app,device=0000:00:02.0,kind=submit,namespace=default,pod=pod-a,vendor=i915}", 2)
	assertMetric(t, got,
		"kubenpu_ioctl_total{container=app,device=0000:00:02.0,kind=wait,namespace=default,pod=pod-a,vendor=i915}", 1)
}

func TestIncEventsDropped(t *testing.T) {
	c := NewCollector()
	c.IncEventsDropped(ReasonQueueFull)
	c.IncEventsDropped(ReasonQueueFull)
	c.IncEventsDropped(ReasonNotPod)

	got := gather(t, c)

	assertMetric(t, got, "kubenpu_events_dropped_total{reason=queue_full}", 2)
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

func TestCgroupIndexRebuildsSource(t *testing.T) {
	c := NewCollector()
	c.SetCgroupIndexRebuildsSource(func() uint64 {
		return 3
	})

	assertMetric(t, gather(t, c), "kubenpu_cgroup_index_rebuilds_total{}", 3)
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
	ch := make(chan *prometheus.Desc, 16)
	NewCollector().Describe(ch)
	close(ch)

	count := 0
	for range ch {
		count++
	}

	if count != 6 {
		t.Errorf("Describe() sent %d descriptors, want 6", count)
	}
}
