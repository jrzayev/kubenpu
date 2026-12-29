package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
)

const noSeries = testagent.NoSeries

type agent struct {
	*testagent.Agent
	firstCalls int64
}

type sample struct {
	memory string
	busy   string
	bytes  string
	allocs string
	waits  string
	errors string
}

func (s sample) String() string {
	return fmt.Sprintf("memory=%s busy=%s bytes=%s allocs=%s waits=%s errors=%s",
		s.memory, s.busy, s.bytes, s.allocs, s.waits, s.errors)
}

func startAgent(ctx context.Context, path string) (*agent, error) {
	a, err := testagent.Start(ctx, path)
	if err != nil {
		return nil, err
	}

	return &agent{Agent: a, firstCalls: kfdCalls.Load()}, nil
}

func readSample(metrics string, gpus []gpu) (sample, error) {
	const vendor, kfd = `vendor="amdgpu"`, `device="kfd"`

	sumGPUs := func(name string) (string, error) {
		total, err := testagent.SumSeries(metrics, name, vendor)
		if err != nil || total == noSeries {
			return total, err
		}

		found := 0.0
		for address := range addresses(gpus) {
			text, aerr := testagent.SumSeries(metrics, name, vendor, `device="`+address+`"`)
			if aerr != nil {
				return "", aerr
			}
			if text == noSeries {
				continue
			}
			value, perr := strconv.ParseFloat(text, 64)
			if perr != nil {
				return "", perr
			}
			found += value
		}
		if strconv.FormatFloat(found, 'f', -1, 64) != total {
			return "", fmt.Errorf("%s has a series with an unknown device", name)
		}

		return total, nil
	}

	memory, memoryErr := sumGPUs("kubenpu_gpu_memory_allocated_bytes")
	busy, busyErr := sumGPUs("kubenpu_gpu_compute_units_busy")
	allocated, bytesErr := testagent.SumSeries(metrics, "kubenpu_alloc_bytes_total", vendor, kfd)
	allocs, allocsErr := testagent.SumSeries(metrics, "kubenpu_ioctl_total", vendor, kfd, `kind="alloc"`)
	waits, waitsErr := testagent.SumSeries(metrics, "kubenpu_ioctl_total", vendor, kfd, `kind="wait"`)
	failed, failedErr := testagent.SumSeries(metrics, "kubenpu_ioctl_errors_total", vendor, kfd)

	return sample{memory: memory, busy: busy, bytes: allocated, allocs: allocs, waits: waits, errors: failed},
		errors.Join(memoryErr, busyErr, bytesErr, allocsErr, waitsErr, failedErr)
}

func addresses(gpus []gpu) map[string]uint64 {
	units := make(map[string]uint64)
	for _, g := range gpus {
		units[g.address] += g.units
	}

	return units
}

func (a *agent) checkCalls(ctx context.Context, name string) error {
	want := strconv.FormatInt(kfdCalls.Load()-a.firstCalls, 10)

	return a.WaitFor(ctx, name, "calls="+want, func(metrics string) (string, error) {
		calls, err := testagent.SumSeries(metrics, "kubenpu_ioctl_total", `device="kfd"`)
		return "calls=" + calls, err
	})
}

func (a *agent) checkDrops(ctx context.Context, name string, unreadable int) error {
	want := fmt.Sprintf("lost=0 skipped=0 unknown=0 unreadable=%d submits=none", unreadable)

	return a.WaitFor(ctx, name, want, func(metrics string) (string, error) {
		dropped := func(reason string) (string, error) {
			return testagent.SumSeries(metrics, "kubenpu_events_dropped_total", `reason="`+reason+`"`)
		}
		lost, lostErr := dropped("ringbuf_full")
		skipped, skippedErr := dropped("program_skipped")
		unknown, unknownErr := dropped("device_unknown")
		failed, failedErr := dropped("user_memory_unreadable")
		submits, submitsErr := testagent.SumSeries(metrics, "kubenpu_ioctl_total", `device="kfd"`, `kind="submit"`)

		return fmt.Sprintf("lost=%s skipped=%s unknown=%s unreadable=%s submits=%s", lost, skipped, unknown, failed, submits),
			errors.Join(lostErr, skippedErr, unknownErr, failedErr, submitsErr)
	})
}

func (a *agent) checkDevices(ctx context.Context, name string, gpus []gpu, submits int) error {
	units := addresses(gpus)
	want := "submits=" + noSeries
	if submits > 0 {
		want = fmt.Sprintf("submits=%d", submits)
	}
	for _, g := range gpus {
		if total, ok := units[g.address]; ok {
			want += fmt.Sprintf(" %s: devices=1 units=%d", g.address, total)
			delete(units, g.address)
		}
	}

	return a.WaitFor(ctx, name, want, func(metrics string) (string, error) {
		calls, err := testagent.SumSeries(metrics, "kubenpu_ioctl_total", `vendor="amdgpu"`, `kind="submit"`)
		got := "submits=" + calls

		seen := make(map[string]bool)
		for _, g := range gpus {
			if seen[g.address] {
				continue
			}
			seen[g.address] = true

			device := `device="` + g.address + `"`
			devices, devicesErr := testagent.SumSeries(metrics, "kubenpu_device_info", device, `vendor="amdgpu"`)
			total, totalErr := testagent.SumSeries(metrics, "kubenpu_gpu_compute_units", device, `vendor="amdgpu"`)
			got += fmt.Sprintf(" %s: devices=%s units=%s", g.address, devices, total)
			err = errors.Join(err, devicesErr, totalErr)
		}

		return got, err
	})
}

func (a *agent) runSteps(ctx context.Context, gpus []gpu, steps []testagent.Step) error {
	return a.RunSteps(ctx, steps, func(metrics string) (fmt.Stringer, error) { return readSample(metrics, gpus) })
}
