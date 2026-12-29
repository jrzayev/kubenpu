package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
	"golang.org/x/sys/unix"
)

const (
	objectA = firstObject + iota
	objectB
	objectC
	objectD
	objectE
	objectF
	objectG
	objectH
)

const (
	unalignedSize = 100000
	alignedSize   = 128 << 10
	tooMuchMemory = 2048 * mib
	uvmCallCount  = 10

	childCalls = 4
)

type child struct {
	cmd *exec.Cmd
}

func wantError(want error, call func() error) func() error {
	return func() error {
		if err := call(); !errors.Is(err, want) {
			return fmt.Errorf("got error %w, want %w", err, want)
		}
		return nil
	}
}

func count(value int) string {
	return strconv.Itoa(value)
}

func memorySteps(s *session, gpu string) []testagent.Step {
	alloc := func(parent, object uint32, size, want uint64, l layout) func() error {
		return func() error {
			got, err := s.allocMemory(parent, object, size, l)
			if err == nil && got != want {
				err = fmt.Errorf("driver returned %d bytes, want %d", got, want)
			}
			return err
		}
	}
	free := func(parent, object uint32) func() error {
		return func() error { return s.free(parent, object) }
	}
	heap := func(function, object, flags uint32, size uint64) func() error {
		return func() error { return s.heap(function, deviceHandle, object, flags, size) }
	}
	access := layout{access: true}

	return []testagent.Step{
		{
			Name: "device opened",
			Do:   []func() error{func() error { return s.open(gpu) }},
			Want: sample{memory: "0", bytes: noSeries, allocs: noSeries, errors: noSeries},
		},
		{
			Name: "memory allocated with 48 byte argument",
			Do:   []func() error{alloc(subdeviceHandle, objectA, 2*mib, 2*mib, access)},
			Want: sample{memory: count(2 * mib), bytes: count(2 * mib), allocs: "1", errors: noSeries},
		},
		{
			Name: "memory allocated with 32 byte argument",
			Do:   []func() error{alloc(deviceHandle, objectB, mib, mib, layout{})},
			Want: sample{memory: count(3 * mib), bytes: count(3 * mib), allocs: "2", errors: noSeries},
		},
		{
			Name: "memory allocated with XFER wrapper",
			Do: []func() error{
				alloc(subdeviceHandle, objectC, mib, mib, layout{access: true, xfer: true}),
				alloc(deviceHandle, objectD, mib, mib, layout{xfer: true}),
			},
			Want: sample{memory: count(5 * mib), bytes: count(5 * mib), allocs: "4", errors: noSeries},
		},
		{
			Name: "driver returns a bigger size",
			Do:   []func() error{alloc(subdeviceHandle, objectE, unalignedSize, alignedSize, access)},
			Want: sample{memory: count(5*mib + alignedSize), bytes: count(5*mib + alignedSize), allocs: "5", errors: noSeries},
		},
		{
			Name: "ioctl fails",
			Do: []func() error{
				wantError(unix.EFAULT, func() error {
					_, err := s.alloc(subdeviceHandle, objectF, classMemory, invalidPointer, access)
					return err
				}),
				wantError(unix.EFAULT, s.allocWithBadXfer),
			},
			Want: sample{memory: count(5*mib + alignedSize), bytes: count(5*mib + alignedSize), allocs: "6", errors: "2"},
		},
		{
			Name: "driver error with ioctl result 0",
			Do:   []func() error{wantError(statusError(statusNoMemory), alloc(subdeviceHandle, objectF, tooMuchMemory, 0, access))},
			Want: sample{memory: count(5*mib + alignedSize), bytes: count(5*mib + alignedSize), allocs: "7", errors: "2"},
		},
		{
			Name: "object freed",
			Do:   []func() error{free(subdeviceHandle, objectA)},
			Want: sample{memory: count(3*mib + alignedSize), bytes: count(5*mib + alignedSize), allocs: "7", errors: "2"},
		},
		{
			Name: "object freed twice",
			Do:   []func() error{free(subdeviceHandle, objectA)},
			Want: sample{memory: count(3*mib + alignedSize), bytes: count(5*mib + alignedSize), allocs: "7", errors: "2"},
		},
		{
			Name: "handle reused",
			Do:   []func() error{alloc(subdeviceHandle, objectA, 3*mib, 3*mib, access)},
			Want: sample{memory: count(6*mib + alignedSize), bytes: count(8*mib + alignedSize), allocs: "8", errors: "2"},
		},
		{
			Name: "free fails",
			Do: []func() error{
				wantError(unix.EINVAL, func() error { return s.freeWithWrongSize(objectA) }),
				wantError(statusError(statusInvalidParent), free(invalidHandle, objectA)),
			},
			Want: sample{memory: count(6*mib + alignedSize), bytes: count(8*mib + alignedSize), allocs: "8", errors: "3"},
		},
		{
			Name: "second object keeps the memory",
			Do: []func() error{
				func() error { return s.dup(subdeviceHandle, objectF, objectB) },
				free(deviceHandle, objectB),
			},
			Want: sample{memory: count(6*mib + alignedSize), bytes: count(8*mib + alignedSize), allocs: "8", errors: "3"},
		},
		{
			Name: "second object freed",
			Do:   []func() error{free(subdeviceHandle, objectF)},
			Want: sample{memory: count(5*mib + alignedSize), bytes: count(8*mib + alignedSize), allocs: "8", errors: "3"},
		},
		{
			Name: "memory allocated with the old heap call",
			Do:   []func() error{heap(heapAllocSize, objectG, 0, mib), heap(heapAllocSize, objectH, heapVirtual, mib)},
			Want: sample{memory: count(6*mib + alignedSize), bytes: count(9*mib + alignedSize), allocs: "9", errors: "3"},
		},
		{
			Name: "memory freed with the old heap call",
			Do:   []func() error{heap(heapFree, objectG, 0, 0)},
			Want: sample{memory: count(5*mib + alignedSize), bytes: count(9*mib + alignedSize), allocs: "9", errors: "3"},
		},
		{
			Name: "parent freed",
			Do:   []func() error{free(deviceHandle, subdeviceHandle)},
			Want: sample{memory: count(mib), bytes: count(9*mib + alignedSize), allocs: "9", errors: "3"},
		},
		{
			Name: "client freed",
			Do:   []func() error{func() error { return s.free(0, s.client) }},
			Want: sample{memory: "0", bytes: count(9*mib + alignedSize), allocs: "9", errors: "3"},
		},
		{
			Name: "memory allocated with a new client",
			Do:   []func() error{s.addClient, alloc(subdeviceHandle, 0, 2*mib, 2*mib, access)},
			Want: sample{memory: count(2 * mib), bytes: count(11*mib + alignedSize), allocs: "10", errors: "3"},
		},
		{
			Name: "device closed without free",
			Do:   []func() error{s.close},
			Want: sample{memory: "0", bytes: count(11*mib + alignedSize), allocs: "10", errors: "3"},
		},
	}
}

func startChild(path string, args ...string) (*child, error) {
	c := &child{cmd: exec.Command(path)}
	c.cmd.Args = append(c.cmd.Args, args...)
	c.cmd.Stderr = os.Stderr

	output, err := c.cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}
	if err = c.cmd.Start(); err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}

	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.Join(fmt.Errorf("read process output: %w", err), c.stop(syscall.SIGKILL))
	}
	if !strings.HasPrefix(line, readyMessage) {
		return nil, errors.Join(fmt.Errorf("process is not ready: %q", line), c.stop(syscall.SIGKILL))
	}
	controlCalls.Add(childCalls)

	return c, nil
}

func (c *child) stop(sig syscall.Signal) error {
	if err := c.cmd.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("stop process: %w", err)
	}

	var exitErr *exec.ExitError
	if err := c.cmd.Wait(); err != nil && !errors.As(err, &exitErr) {
		return fmt.Errorf("wait for process: %w", err)
	}

	return nil
}

func processSteps(cfg config) []testagent.Step {
	var first, second *child

	start := func(c **child, memoryMiB string) func() error {
		return func() error {
			path, err := os.Executable()
			if err != nil {
				return fmt.Errorf("find own binary: %w", err)
			}

			*c, err = startChild(path, "-driver="+cfg.driver, "-memory="+memoryMiB, "-hold=1h")
			return err
		}
	}

	return []testagent.Step{
		{
			Name: "second process",
			Do:   []func() error{start(&first, "4")},
			Want: sample{memory: count(4 * mib), bytes: count(15*mib + alignedSize), allocs: "11", errors: "3"},
		},
		{
			Name: "third process",
			Do:   []func() error{start(&second, "8")},
			Want: sample{memory: count(12 * mib), bytes: count(23*mib + alignedSize), allocs: "12", errors: "3"},
		},
		{
			Name: "process killed",
			Do:   []func() error{func() error { return first.stop(syscall.SIGKILL) }},
			Want: sample{memory: count(8 * mib), bytes: count(23*mib + alignedSize), allocs: "12", errors: "3"},
		},
		{
			Name: "process ended",
			Do:   []func() error{func() error { return second.stop(syscall.SIGTERM) }},
			Want: sample{memory: "0", bytes: count(23*mib + alignedSize), allocs: "12", errors: "3"},
		},
	}
}

func lateSteps(s *session, gpu string) []testagent.Step {
	alloc := func(object uint32) func() error {
		return func() error {
			_, err := s.allocMemory(subdeviceHandle, object, 2*mib, layout{access: true})
			return err
		}
	}

	return []testagent.Step{
		{
			Name: "memory was allocated before the agent",
			Want: sample{memory: noSeries, bytes: noSeries, allocs: noSeries, errors: noSeries},
		},
		{
			Name: "more memory allocated",
			Do:   []func() error{alloc(objectB)},
			Want: sample{memory: noSeries, bytes: count(2 * mib), allocs: "1", errors: noSeries},
		},
		{
			Name: "device closed",
			Do:   []func() error{s.close},
			Want: sample{memory: noSeries, bytes: count(2 * mib), allocs: "1", errors: noSeries},
		},
		{
			Name: "device opened again",
			Do:   []func() error{func() error { return s.open(gpu) }, alloc(objectA)},
			Want: sample{memory: count(2 * mib), bytes: count(4 * mib), allocs: "2", errors: noSeries},
		},
		{
			Name: "device closed again",
			Do:   []func() error{s.close},
			Want: sample{memory: "0", bytes: count(4 * mib), allocs: "2", errors: noSeries},
		},
	}
}

func hookLog(file string) string {
	hook := "kprobe/kretprobe"
	if hasBTF(file) {
		hook = "fentry/fexit"
	}

	return fmt.Sprintf("module %s traced with %s", moduleName(file), hook)
}

func (a *agent) checkUvm(ctx context.Context, cfg config) error {
	if cfg.driver == driverNvidia {
		if err := loadModule(cfg.modules, moduleUvm); err != nil {
			return err
		}
		if err := a.waitForLog(ctx, hookLog(moduleUvm), 1); err != nil {
			return err
		}
	}

	s := &session{}
	if err := errors.Join(s.openUvm(), s.uvmCalls(uvmCallCount), s.close()); err != nil {
		return err
	}

	return a.WaitFor(ctx, "uvm calls", count(uvmCallCount), func(metrics string) (string, error) {
		return testagent.SumSeries(metrics, "kubenpu_ioctl_total", `device="nvidia-uvm"`, `kind="unknown"`)
	})
}

func (a *agent) checkReload(ctx context.Context, cfg config, gpu string) error {
	if err := errors.Join(unloadModule(ctx, moduleUvm), unloadModule(ctx, cfg.driver)); err != nil {
		return err
	}
	if err := a.waitForLog(ctx, "module "+cfg.driver+" unloaded", 1); err != nil {
		return err
	}

	if err := loadModule(cfg.modules, cfg.driver); err != nil {
		return err
	}
	if err := a.waitForLog(ctx, hookLog(cfg.driver), 2); err != nil {
		return err
	}

	s := &session{}
	return a.runSteps(ctx, []testagent.Step{
		{
			Name: "memory allocated after the driver was loaded again",
			Do: []func() error{
				func() error { return s.open(gpu) },
				func() error {
					_, err := s.allocMemory(subdeviceHandle, objectA, mib, layout{access: true})
					return err
				},
			},
			Want: sample{memory: count(mib), bytes: count(24*mib + alignedSize), allocs: "13", errors: "3"},
		},
		{
			Name: "device closed after the driver was loaded again",
			Do:   []func() error{s.close},
			Want: sample{memory: "0", bytes: count(24*mib + alignedSize), allocs: "13", errors: "3"},
		},
	})
}

func checkEarlyAgent(ctx context.Context, cfg config, gpu string) (err error) {
	a, err := startAgent(ctx, cfg.agent)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.Stop()) }()

	return errors.Join(
		a.waitForLog(ctx, hookLog(cfg.driver), 1),
		a.runSteps(ctx, append(memorySteps(&session{}, gpu), processSteps(cfg)...)),
		a.checkUvm(ctx, cfg),
		a.checkReload(ctx, cfg, gpu),
		a.checkCalls(ctx, "every call reported once"),
		a.checkDrops(ctx, "nothing lost", 1),
	)
}

func checkLateAgent(ctx context.Context, cfg config, gpu string) (err error) {
	s := &session{}
	if err = s.open(gpu); err != nil {
		return err
	}
	if _, err = s.allocMemory(subdeviceHandle, objectA, mib, layout{access: true}); err != nil {
		return err
	}

	a, err := startAgent(ctx, cfg.agent)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.Stop()) }()

	return errors.Join(
		a.runSteps(ctx, lateSteps(s, gpu)),
		a.waitForLog(ctx, fmt.Sprintf("GPU memory of process %d in", os.Getpid()), 1),
		a.checkCalls(ctx, "every call after the start reported once"),
		a.checkDrops(ctx, "nothing lost after a late start", 0),
	)
}

func checkAgent(ctx context.Context, cfg config) error {
	if moduleLoaded(cfg.driver) {
		if _, err := findGPU(); err != nil {
			return err
		}
	} else if err := loadModule(cfg.modules, cfg.driver); err != nil {
		return err
	}

	gpu, err := findGPU()
	if err != nil {
		return err
	}

	return errors.Join(checkEarlyAgent(ctx, cfg, gpu), checkLateAgent(ctx, cfg, gpu))
}
