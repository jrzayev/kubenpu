package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
)

const noSeries = testagent.NoSeries

type agent struct {
	*testagent.Agent
	firstCalls int64
}

type sample struct {
	memory string
	bytes  string
	allocs string
	errors string
}

func (s sample) String() string {
	return fmt.Sprintf("memory=%s bytes=%s allocs=%s errors=%s", s.memory, s.bytes, s.allocs, s.errors)
}

func startAgent(ctx context.Context, path string) (*agent, error) {
	a, err := testagent.Start(ctx, path)
	if err != nil {
		return nil, err
	}

	return &agent{Agent: a, firstCalls: controlCalls.Load()}, nil
}

func readSample(metrics string) (sample, error) {
	const vendor = `vendor="nvidia"`

	memory, memoryErr := testagent.SumSeries(metrics, "kubenpu_gpu_memory_allocated_bytes", vendor)
	allocated, bytesErr := testagent.SumSeries(metrics, "kubenpu_alloc_bytes_total", vendor)
	allocs, allocsErr := testagent.SumSeries(metrics, "kubenpu_ioctl_total", vendor, `kind="alloc"`)
	failed, failedErr := testagent.SumSeries(metrics, "kubenpu_ioctl_errors_total", vendor)

	return sample{memory: memory, bytes: allocated, allocs: allocs, errors: failed},
		errors.Join(memoryErr, bytesErr, allocsErr, failedErr)
}

func (a *agent) waitForLog(ctx context.Context, text string, count int) error {
	deadline := time.Now().Add(testagent.CheckTimeout)

	for strings.Count(a.Output(), text) != count {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fmt.Errorf("agent logged %q %d times, want %d\n%s",
				text, strings.Count(a.Output(), text), count, a.Output())
		}
		testagent.Hold(ctx, testagent.PollInterval)
	}

	fmt.Printf("ok   agent logged %q %d times\n", text, count)
	return nil
}

func (a *agent) checkCalls(ctx context.Context, name string) error {
	want := strconv.FormatInt(controlCalls.Load()-a.firstCalls, 10)

	return a.WaitFor(ctx, name, "calls="+want, func(metrics string) (string, error) {
		calls, err := testagent.SumSeries(metrics, "kubenpu_ioctl_total", `device="nvidiactl"`)
		return "calls=" + calls, err
	})
}

func (a *agent) checkDrops(ctx context.Context, name string, unreadable int) error {
	want := fmt.Sprintf("lost=0 skipped=0 unreadable=%d submits=none", unreadable)

	return a.WaitFor(ctx, name, want, func(metrics string) (string, error) {
		lost, lostErr := testagent.SumSeries(metrics, "kubenpu_events_dropped_total", `reason="ringbuf_full"`)
		skipped, skippedErr := testagent.SumSeries(metrics, "kubenpu_events_dropped_total", `reason="program_skipped"`)
		failed, failedErr := testagent.SumSeries(metrics, "kubenpu_events_dropped_total", `reason="user_memory_unreadable"`)
		submits, submitsErr := testagent.SumSeries(metrics, "kubenpu_ioctl_total", `vendor="nvidia"`, `kind="submit"`)

		return fmt.Sprintf("lost=%s skipped=%s unreadable=%s submits=%s", lost, skipped, failed, submits),
			errors.Join(lostErr, skippedErr, failedErr, submitsErr)
	})
}

func (a *agent) runSteps(ctx context.Context, steps []testagent.Step) error {
	return a.RunSteps(ctx, steps, func(metrics string) (fmt.Stringer, error) { return readSample(metrics) })
}
