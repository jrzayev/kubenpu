package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	agentTimeout = 30 * time.Second
	checkTimeout = 10 * time.Second
	pollInterval = 200 * time.Millisecond

	noSeries = "none"
)

type outputBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

type agent struct {
	cmd        *exec.Cmd
	url        string
	output     outputBuffer
	done       chan error
	firstCalls int64
}

type sample struct {
	memory string
	bytes  string
	allocs string
	errors string
}

type agentStep struct {
	name string
	do   []func() error
	want sample
}

func (b *outputBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buffer.Write(data)
}

func (b *outputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buffer.String()
}

func (s sample) String() string {
	return fmt.Sprintf("memory=%s bytes=%s allocs=%s errors=%s", s.memory, s.bytes, s.allocs, s.errors)
}

func freePort() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("find a free port: %w", err)
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	return port, errors.Join(err, listener.Close())
}

func startAgent(ctx context.Context, path string) (*agent, error) {
	port, err := freePort()
	if err != nil {
		return nil, err
	}

	a := &agent{
		cmd:  exec.Command(path, "-mode=host"),
		url:  "http://" + net.JoinHostPort("127.0.0.1", port),
		done: make(chan error, 1),
	}
	a.cmd.Stdout = &a.output
	a.cmd.Stderr = &a.output
	a.cmd.Env = append(os.Environ(),
		"KUBENPU_HOST=127.0.0.1",
		"KUBENPU_PORT="+port,
		"KUBENPU_INTERVAL=1",
	)

	if err = a.cmd.Start(); err != nil {
		return nil, fmt.Errorf("start agent: %w", err)
	}
	go func() {
		a.done <- a.cmd.Wait()
	}()

	deadline := time.Now().Add(agentTimeout)
	for {
		if _, err = a.get(ctx, "/readyz"); err == nil {
			a.firstCalls = controlCalls.Load()
			return a, nil
		}

		select {
		case err = <-a.done:
			return nil, fmt.Errorf("agent exited before it was ready: %w\n%s", err, a.output.String())
		case <-time.After(pollInterval):
		}

		if ctx.Err() != nil || time.Now().After(deadline) {
			return nil, errors.Join(fmt.Errorf("agent is not ready: %w", err), a.stop())
		}
	}
}

func (a *agent) stop() error {
	if err := a.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("stop agent: %w", err)
	}

	select {
	case err := <-a.done:
		if err != nil {
			return fmt.Errorf("agent failed: %w\n%s", err, a.output.String())
		}
		return nil
	case <-time.After(agentTimeout):
		return errors.Join(errors.New("agent does not stop after SIGTERM"), a.cmd.Process.Kill())
	}
}

func (a *agent) get(ctx context.Context, path string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.url+path, nil)
	if err != nil {
		return "", err
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: status %d", path, response.StatusCode)
	}

	return string(body), nil
}

func sumSeries(metrics, name string, labels ...string) (string, error) {
	total, found := 0.0, false

	for line := range strings.Lines(metrics) {
		series, text, ok := strings.Cut(strings.TrimSpace(line), "} ")
		if !ok || !strings.HasPrefix(series, name+"{") {
			continue
		}

		matches := true
		for _, label := range labels {
			matches = matches && strings.Contains(series, label)
		}
		if !matches {
			continue
		}

		value, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return "", fmt.Errorf("invalid value of %s: %w", name, err)
		}
		total += value
		found = true
	}

	if !found {
		return noSeries, nil
	}

	return strconv.FormatFloat(total, 'f', -1, 64), nil
}

func readSample(metrics string) (sample, error) {
	const vendor = `vendor="nvidia"`

	memory, memoryErr := sumSeries(metrics, "kubenpu_gpu_memory_allocated_bytes", vendor)
	allocated, bytesErr := sumSeries(metrics, "kubenpu_alloc_bytes_total", vendor)
	allocs, allocsErr := sumSeries(metrics, "kubenpu_ioctl_total", vendor, `kind="alloc"`)
	failed, failedErr := sumSeries(metrics, "kubenpu_ioctl_errors_total", vendor)

	return sample{memory: memory, bytes: allocated, allocs: allocs, errors: failed},
		errors.Join(memoryErr, bytesErr, allocsErr, failedErr)
}

func (a *agent) waitFor(ctx context.Context, name, want string, read func(metrics string) (string, error)) error {
	deadline := time.Now().Add(checkTimeout)

	for {
		metrics, err := a.get(ctx, "/metrics")
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}

		got, err := read(metrics)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if got == want {
			fmt.Printf("ok   %s: %s\n", name, got)
			return nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fmt.Errorf("%s: got %s, want %s", name, got, want)
		}

		hold(ctx, pollInterval)
	}
}

func (a *agent) waitForLog(ctx context.Context, text string, count int) error {
	deadline := time.Now().Add(checkTimeout)

	for strings.Count(a.output.String(), text) != count {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fmt.Errorf("agent logged %q %d times, want %d\n%s",
				text, strings.Count(a.output.String(), text), count, a.output.String())
		}
		hold(ctx, pollInterval)
	}

	fmt.Printf("ok   agent logged %q %d times\n", text, count)
	return nil
}

func (a *agent) checkCalls(ctx context.Context, name string) error {
	want := strconv.FormatInt(controlCalls.Load()-a.firstCalls, 10)

	return a.waitFor(ctx, name, "calls="+want, func(metrics string) (string, error) {
		calls, err := sumSeries(metrics, "kubenpu_ioctl_total", `device="nvidiactl"`)
		return "calls=" + calls, err
	})
}

func (a *agent) checkDrops(ctx context.Context, name string, unreadable int) error {
	want := fmt.Sprintf("lost=0 skipped=0 unreadable=%d submits=none", unreadable)

	return a.waitFor(ctx, name, want, func(metrics string) (string, error) {
		lost, lostErr := sumSeries(metrics, "kubenpu_events_dropped_total", `reason="ringbuf_full"`)
		skipped, skippedErr := sumSeries(metrics, "kubenpu_events_dropped_total", `reason="program_skipped"`)
		failed, failedErr := sumSeries(metrics, "kubenpu_events_dropped_total", `reason="user_memory_unreadable"`)
		submits, submitsErr := sumSeries(metrics, "kubenpu_ioctl_total", `vendor="nvidia"`, `kind="submit"`)

		return fmt.Sprintf("lost=%s skipped=%s unreadable=%s submits=%s", lost, skipped, failed, submits),
			errors.Join(lostErr, skippedErr, failedErr, submitsErr)
	})
}

func (a *agent) runSteps(ctx context.Context, steps []agentStep) error {
	var errs []error

	for _, step := range steps {
		for _, action := range step.do {
			if err := action(); err != nil {
				return errors.Join(append(errs, fmt.Errorf("%s: %w", step.name, err))...)
			}
		}

		errs = append(errs, a.waitFor(ctx, step.name, step.want.String(), func(metrics string) (string, error) {
			got, err := readSample(metrics)
			return got.String(), err
		}))
		if ctx.Err() != nil {
			break
		}
	}

	return errors.Join(errs...)
}
