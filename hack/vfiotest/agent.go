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
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	agentTimeout = 30 * time.Second
	checkTimeout = 10 * time.Second
	pollInterval = 200 * time.Millisecond

	noSeries      = "none"
	unknownDMALog = "DMA size is unknown"
)

type agent struct {
	cmd    *exec.Cmd
	url    string
	output bytes.Buffer
	done   chan error
}

type sample struct {
	open       string
	interrupts string
	dma        string
}

type agentStep struct {
	name string
	do   []func() error
	want sample
}

func (s sample) String() string {
	return fmt.Sprintf("open=%s interrupts=%s dma=%s", s.open, s.interrupts, s.dma)
}

func readPciID(address string) (string, error) {
	var ids []string

	for _, name := range []string{"vendor", "device"} {
		data, err := os.ReadFile(filepath.Join("/sys/bus/pci/devices", address, name))
		if err != nil {
			return "", fmt.Errorf("read PCI ID: %w", err)
		}
		ids = append(ids, strings.TrimPrefix(strings.TrimSpace(string(data)), "0x"))
	}

	return strings.Join(ids, ":"), nil
}

func freePort() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("find a free port: %w", err)
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	return port, errors.Join(err, listener.Close())
}

func startAgent(ctx context.Context, path, pciID string) (*agent, error) {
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
		"KUBENPU_VFIO_PCI_IDS="+pciID,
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

func sumSeries(metrics, name, label string) (string, error) {
	total, found := 0.0, false

	for line := range strings.Lines(metrics) {
		labels, text, ok := strings.Cut(strings.TrimSpace(line), "} ")
		if !ok || !strings.HasPrefix(labels, name+"{") || !strings.Contains(labels, label) {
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

func readSample(metrics, device string) (sample, error) {
	label := fmt.Sprintf("device=%q", device)

	open, openErr := sumSeries(metrics, "kubenpu_device_open", label)
	interrupts, interruptsErr := sumSeries(metrics, "kubenpu_interrupts_total", label)
	dma, dmaErr := sumSeries(metrics, "kubenpu_dma_mapped_bytes", "")

	return sample{open: open, interrupts: interrupts, dma: dma}, errors.Join(openErr, interruptsErr, dmaErr)
}

func (a *agent) check(ctx context.Context, device string, step agentStep) error {
	deadline := time.Now().Add(checkTimeout)

	for {
		metrics, err := a.get(ctx, "/metrics")
		if err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}

		got, err := readSample(metrics, device)
		if err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
		if got == step.want {
			fmt.Printf("ok   %s: %s\n", step.name, got)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: got %s, want %s", step.name, got, step.want)
		}

		hold(ctx, pollInterval)
	}
}

func agentSteps(s *session, cfg config) []agentStep {
	raise := func() error { return s.raise(cfg.interrupts) }
	total := func(times int) string { return strconv.Itoa(times * cfg.interrupts) }
	dma := strconv.Itoa(cfg.dmaMiB << 20)

	return []agentStep{
		{
			name: "device was open before the agent",
			want: sample{open: "1", interrupts: noSeries, dma: noSeries},
		},
		{
			name: "new interrupts",
			do:   []func() error{raise},
			want: sample{open: "1", interrupts: total(1), dma: noSeries},
		},
		{
			name: "more memory mapped",
			do:   []func() error{s.mapExtraDMA, raise},
			want: sample{open: "1", interrupts: total(2), dma: noSeries},
		},
		{
			name: "interrupts set again",
			do:   []func() error{s.enableInterrupts, raise},
			want: sample{open: "1", interrupts: total(3), dma: noSeries},
		},
		{
			name: "interrupts set again with a new eventfd",
			do:   []func() error{s.setNewEventfd, raise},
			want: sample{open: "1", interrupts: total(4), dma: noSeries},
		},
		{
			name: "interrupts disabled and set again",
			do:   []func() error{s.disableInterrupts, s.enableInterrupts, raise},
			want: sample{open: "1", interrupts: total(5), dma: noSeries},
		},
		{
			name: "device closed",
			do:   []func() error{s.close},
			want: sample{open: noSeries, interrupts: total(5), dma: noSeries},
		},
		{
			name: "device opened again",
			do:   []func() error{func() error { return s.setup(cfg) }, raise},
			want: sample{open: "1", interrupts: total(6), dma: dma},
		},
		{
			name: "device closed again",
			do:   []func() error{s.close},
			want: sample{open: noSeries, interrupts: total(6), dma: noSeries},
		},
	}
}

func (a *agent) runSteps(ctx context.Context, device string, steps []agentStep) error {
	var errs []error

	for _, step := range steps {
		for _, action := range step.do {
			if err := action(); err != nil {
				return errors.Join(append(errs, fmt.Errorf("%s: %w", step.name, err))...)
			}
		}

		errs = append(errs, a.check(ctx, device, step))
		if ctx.Err() != nil {
			break
		}
	}

	return errors.Join(errs...)
}

func checkAgent(ctx context.Context, cfg config) error {
	pciID, err := readPciID(cfg.device)
	if err != nil {
		return err
	}

	s := &session{}
	if err = s.setup(cfg); err != nil {
		return err
	}
	if err = s.raise(cfg.interrupts); err != nil {
		return err
	}

	a, err := startAgent(ctx, cfg.agent, pciID)
	if err != nil {
		return err
	}

	stepsErr := a.runSteps(ctx, cfg.device, agentSteps(s, cfg))
	if err = a.stop(); err != nil {
		return errors.Join(stepsErr, err)
	}

	if lines := strings.Count(a.output.String(), unknownDMALog); lines != 1 {
		return errors.Join(stepsErr, fmt.Errorf("agent logged the unknown DMA size %d times, want 1", lines))
	}

	return stepsErr
}
