package testagent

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
	CheckTimeout = 10 * time.Second
	PollInterval = 200 * time.Millisecond

	NoSeries = "none"

	agentTimeout = 30 * time.Second
)

type outputBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

type Agent struct {
	cmd    *exec.Cmd
	url    string
	output outputBuffer
	done   chan error
}

type Step struct {
	Name string
	Do   []func() error
	Want fmt.Stringer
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

func Hold(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func freePort() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("find a free port: %w", err)
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	return port, errors.Join(err, listener.Close())
}

func Start(ctx context.Context, path string, env ...string) (*Agent, error) {
	port, err := freePort()
	if err != nil {
		return nil, err
	}

	a := &Agent{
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
	a.cmd.Env = append(a.cmd.Env, env...)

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
			return nil, fmt.Errorf("agent exited before it was ready: %w\n%s", err, a.Output())
		case <-time.After(PollInterval):
		}

		if ctx.Err() != nil || time.Now().After(deadline) {
			return nil, errors.Join(fmt.Errorf("agent is not ready: %w", err), a.Stop())
		}
	}
}

func (a *Agent) Stop() error {
	if err := a.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("stop agent: %w", err)
	}

	select {
	case err := <-a.done:
		if err != nil {
			return fmt.Errorf("agent failed: %w\n%s", err, a.Output())
		}
		return nil
	case <-time.After(agentTimeout):
		return errors.Join(errors.New("agent does not stop after SIGTERM"), a.cmd.Process.Kill())
	}
}

func (a *Agent) Output() string {
	return a.output.String()
}

func (a *Agent) get(ctx context.Context, path string) (string, error) {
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

func (a *Agent) WaitFor(ctx context.Context, name, want string, read func(metrics string) (string, error)) error {
	deadline := time.Now().Add(CheckTimeout)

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

		Hold(ctx, PollInterval)
	}
}

func (a *Agent) WaitForLog(ctx context.Context, text string, count int) error {
	deadline := time.Now().Add(CheckTimeout)

	for strings.Count(a.Output(), text) != count {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fmt.Errorf("agent logged %q %d times, want %d\n%s",
				text, strings.Count(a.Output(), text), count, a.Output())
		}
		Hold(ctx, PollInterval)
	}

	fmt.Printf("ok   agent logged %q %d times\n", text, count)
	return nil
}

func (a *Agent) RunSteps(ctx context.Context, steps []Step, read func(metrics string) (fmt.Stringer, error)) error {
	var errs []error

	for _, step := range steps {
		for _, action := range step.Do {
			if err := action(); err != nil {
				return errors.Join(append(errs, fmt.Errorf("%s: %w", step.Name, err))...)
			}
		}

		errs = append(errs, a.WaitFor(ctx, step.Name, step.Want.String(), func(metrics string) (string, error) {
			got, err := read(metrics)
			if err != nil {
				return "", err
			}
			return got.String(), nil
		}))
		if ctx.Err() != nil {
			break
		}
	}

	return errors.Join(errs...)
}

func SumSeries(metrics, name string, labels ...string) (string, error) {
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
		return NoSeries, nil
	}

	return strconv.FormatFloat(total, 'f', -1, 64), nil
}
