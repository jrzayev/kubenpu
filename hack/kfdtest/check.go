package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
	"github.com/jrzayev/kubenpu/hack/internal/testmodule"
	"golang.org/x/sys/unix"
)

const (
	unalignedSize = 100000
	pageSize      = 4096
	alignedSize   = (unalignedSize + pageSize - 1) / pageSize * pageSize
	tooMuchMemory = 2048 * mib

	olderArgumentSize = 36
	newerArgumentSize = 56

	childCalls = 3
)

func wantError(want error, call func() error) func() error {
	return func() error {
		if err := call(); !errors.Is(err, want) {
			return fmt.Errorf("got error %w, want %w", err, want)
		}
		return nil
	}
}

func count(value uint64) string {
	return strconv.FormatUint(value, 10)
}

func busyUnits(g gpu, percentage uint64) uint64 {
	return g.units * percentage / maxPercent
}

func deviceSteps(s *session, gpus []gpu) []testagent.Step {
	first, last := gpus[0], gpus[len(gpus)-1]
	second := &session{}

	var handle uint64
	var queue uint32

	alloc := func(s *session, g gpu, size uint64, flags uint32) func() error {
		return func() error {
			_, err := s.alloc(g, size, flags)
			return err
		}
	}
	allocArgument := func(argumentSize uint32) func() error {
		return func() error {
			_, err := s.allocWithSize(first, mib, flagVRAM, argumentSize)
			return err
		}
	}

	const allocated = 4*mib + alignedSize
	const requested = 4*mib + unalignedSize
	firstBusy, lastBusy := busyUnits(first, 50), busyUnits(last, 25)

	return []testagent.Step{
		{
			Name: "device opened",
			Do:   []func() error{s.open},
			Want: sample{memory: "0", busy: "0", bytes: noSeries, allocs: noSeries, waits: noSeries, errors: noSeries},
		},
		{
			Name: "GPU memory allocated",
			Do: []func() error{func() (err error) {
				handle, err = s.alloc(first, 2*mib, flagVRAM)
				return err
			}},
			Want: sample{memory: count(2 * mib), busy: "0", bytes: count(2 * mib), allocs: "1", waits: noSeries, errors: noSeries},
		},
		{
			Name: "host memory allocated",
			Do:   []func() error{alloc(s, first, mib, flagGTT)},
			Want: sample{memory: count(2 * mib), busy: "0", bytes: count(2 * mib), allocs: "1", waits: noSeries, errors: noSeries},
		},
		{
			Name: "memory for a queue allocated",
			Do:   []func() error{alloc(s, first, 2*mib, flagVRAM|flagQueue)},
			Want: sample{memory: count(3 * mib), busy: "0", bytes: count(3 * mib), allocs: "2", waits: noSeries, errors: noSeries},
		},
		{
			Name: "driver rounds the size up",
			Do:   []func() error{alloc(s, first, unalignedSize, flagVRAM)},
			Want: sample{memory: count(3*mib + alignedSize), busy: "0", bytes: count(3*mib + unalignedSize), allocs: "3", waits: noSeries, errors: noSeries},
		},
		{
			Name: "argument of a newer program",
			Do:   []func() error{allocArgument(newerArgumentSize)},
			Want: sample{memory: count(allocated), busy: "0", bytes: count(requested), allocs: "4", waits: noSeries, errors: noSeries},
		},
		{
			Name: "argument without flags",
			Do:   []func() error{wantError(unix.EINVAL, allocArgument(olderArgumentSize))},
			Want: sample{memory: count(allocated), busy: "0", bytes: count(requested), allocs: "4", waits: noSeries, errors: "1"},
		},
		{
			Name: "allocation fails",
			Do:   []func() error{wantError(unix.ENOMEM, alloc(s, first, tooMuchMemory, flagVRAM))},
			Want: sample{memory: count(allocated), busy: "0", bytes: count(requested), allocs: "5", waits: noSeries, errors: "2"},
		},
		{
			Name: "argument not readable",
			Do:   []func() error{wantError(unix.EFAULT, s.allocWithBadArgument)},
			Want: sample{memory: count(allocated), busy: "0", bytes: count(requested), allocs: "5", waits: noSeries, errors: "3"},
		},
		{
			Name: "queues created",
			Do: []func() error{
				func() (err error) {
					queue, err = s.createQueue(first, 50)
					return err
				},
				func() error {
					_, err := s.createQueue(last, 25)
					return err
				},
			},
			Want: sample{memory: count(allocated), busy: count(firstBusy + lastBusy), bytes: count(requested), allocs: "5", waits: noSeries, errors: "3"},
		},
		{
			Name: "waited for events",
			Do:   []func() error{func() error { return s.wait(100) }, func() error { return s.wait(0) }},
			Want: sample{memory: count(allocated), busy: count(firstBusy + lastBusy), bytes: count(requested), allocs: "5", waits: "2", errors: "3"},
		},
		{
			Name: "memory freed and queue destroyed",
			Do:   []func() error{func() error { return s.free(handle) }, func() error { return s.destroyQueue(queue) }},
			Want: sample{memory: count(allocated - 2*mib), busy: count(lastBusy), bytes: count(requested), allocs: "5", waits: "2", errors: "3"},
		},
		{
			Name: "second context",
			Do: []func() error{
				second.open, second.createProcess,
				func() error { return alloc(second, last, mib, flagVRAM)() },
				func() error {
					_, err := second.createQueue(first, 50)
					return err
				},
			},
			Want: sample{memory: count(allocated - mib), busy: count(firstBusy + lastBusy), bytes: count(requested + mib), allocs: "6", waits: "2", errors: "3"},
		},
		{
			Name: "second context closed",
			Do:   []func() error{second.close},
			Want: sample{memory: count(allocated - 2*mib), busy: count(lastBusy), bytes: count(requested + mib), allocs: "6", waits: "2", errors: "3"},
		},
	}
}

func processSteps(s *session, gpus []gpu) []testagent.Step {
	const allocated, requested = 2*mib + alignedSize, 5*mib + unalignedSize
	var first, second, child *testagent.Child
	busy := busyUnits(gpus[len(gpus)-1], 25)

	start := func(c **testagent.Child, memoryMiB, percentage string) func() error {
		return func() (err error) {
			*c, err = testagent.StartChild(nil, "-memory="+memoryMiB, "-busy="+percentage, "-hold=1h")
			kfdCalls.Add(childCalls)
			return err
		}
	}
	inherit := func() (err error) {
		fd, err := unix.Dup(s.fd)
		if err != nil {
			return err
		}
		device := os.NewFile(uintptr(fd), kfdPath)
		defer func() { err = errors.Join(err, device.Close()) }()

		child, err = testagent.StartChild([]*os.File{device}, "-inherited", "-hold=1h")
		kfdCalls.Add(1)
		return err
	}

	return []testagent.Step{
		{
			Name: "child process with the device of its parent",
			Do:   []func() error{inherit},
			Want: sample{memory: count(allocated), busy: count(busy), bytes: count(requested), allocs: "6", waits: "2", errors: "4"},
		},
		{
			Name: "child process killed",
			Do:   []func() error{func() error { return child.Stop(syscall.SIGKILL) }},
			Want: sample{memory: count(allocated), busy: count(busy), bytes: count(requested), allocs: "6", waits: "2", errors: "4"},
		},
		{
			Name: "second process",
			Do:   []func() error{start(&first, "4", "50")},
			Want: sample{memory: count(allocated + 4*mib), busy: count(busy + busyUnits(gpus[0], 50)), bytes: count(requested + 4*mib), allocs: "7", waits: "2", errors: "4"},
		},
		{
			Name: "third process",
			Do:   []func() error{start(&second, "8", "0")},
			Want: sample{memory: count(allocated + 12*mib), busy: count(busy + busyUnits(gpus[0], 50)), bytes: count(requested + 12*mib), allocs: "8", waits: "2", errors: "4"},
		},
		{
			Name: "process killed",
			Do:   []func() error{func() error { return first.Stop(syscall.SIGKILL) }},
			Want: sample{memory: count(allocated + 8*mib), busy: count(busy), bytes: count(requested + 12*mib), allocs: "8", waits: "2", errors: "4"},
		},
		{
			Name: "process ended",
			Do:   []func() error{func() error { return second.Stop(syscall.SIGTERM) }},
			Want: sample{memory: count(allocated), busy: count(busy), bytes: count(requested + 12*mib), allocs: "8", waits: "2", errors: "4"},
		},
		{
			Name: "device closed",
			Do:   []func() error{s.close},
			Want: sample{memory: noSeries, busy: noSeries, bytes: count(requested + 12*mib), allocs: "8", waits: "2", errors: "4"},
		},
	}
}

func lateSteps(s *session, gpus []gpu) []testagent.Step {
	busy := count(busyUnits(gpus[0], 50))

	return []testagent.Step{
		{
			Name: "memory was allocated before the agent",
			Want: sample{memory: count(mib), busy: busy, bytes: noSeries, allocs: noSeries, waits: noSeries, errors: noSeries},
		},
		{
			Name: "more memory allocated",
			Do: []func() error{func() error {
				_, err := s.alloc(gpus[0], 2*mib, flagVRAM)
				return err
			}},
			Want: sample{memory: count(3 * mib), busy: busy, bytes: count(2 * mib), allocs: "1", waits: noSeries, errors: noSeries},
		},
		{
			Name: "device closed",
			Do:   []func() error{s.close},
			Want: sample{memory: noSeries, busy: noSeries, bytes: count(2 * mib), allocs: "1", waits: noSeries, errors: noSeries},
		},
	}
}

func openAndAlloc(s *session, g gpu) error {
	if err := s.open(); err != nil {
		return err
	}
	if _, err := s.alloc(g, mib, flagVRAM); err != nil {
		return err
	}
	_, err := s.createQueue(g, 50)

	return err
}

func (a *agent) checkLoad(ctx context.Context, cfg config, loads, submits int, before sample) error {
	if err := cfg.loadDriver(); err != nil {
		return err
	}
	if err := a.WaitForLog(ctx, testmodule.HookLog(driverName), loads); err != nil {
		return err
	}

	gpus, err := findGPUs()
	if err != nil {
		return err
	}

	after := before
	after.memory, after.busy = count(mib), count(busyUnits(gpus[0], 50))
	s := &session{}

	return errors.Join(
		a.runSteps(ctx, gpus, []testagent.Step{
			{Name: "memory allocated after the driver was loaded", Do: []func() error{func() error { return openAndAlloc(s, gpus[0]) }}, Want: after},
			{Name: "device closed after the driver was loaded", Do: []func() error{s.close}, Want: before},
		}),
		a.checkDevices(ctx, "GPUs after the driver was loaded", gpus, submits-1),
		submitDRM(gpus[0]),
		a.checkDevices(ctx, "DRM call after the driver was loaded", gpus, submits),
	)
}

func checkEarlyAgent(ctx context.Context, cfg config, gpus []gpu) (err error) {
	a, err := startAgent(ctx, cfg.agent)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.Stop()) }()

	s := &session{}
	defer func() { err = errors.Join(err, s.close()) }()

	const requested = 18*mib + unalignedSize
	reloaded := sample{memory: noSeries, busy: noSeries, bytes: count(requested), allocs: "9", waits: "2", errors: "4"}

	return errors.Join(
		a.WaitForLog(ctx, testmodule.HookLog(driverName), 1),
		a.runSteps(ctx, gpus, append(deviceSteps(s, gpus), processSteps(s, gpus)...)),
		submitDRM(gpus[0]),
		a.checkDevices(ctx, "GPUs and a DRM call", gpus, 1),
		testmodule.Unload(ctx, driverName),
		a.WaitForLog(ctx, testmodule.UnloadLog(driverName), 1),
		a.checkLoad(ctx, cfg, 2, 2, reloaded),
		a.checkCalls(ctx, "every call reported once"),
		a.checkDrops(ctx, "nothing lost", 1),
	)
}

func checkLateAgent(ctx context.Context, cfg config, gpus []gpu) (err error) {
	s := &session{}
	defer func() { err = errors.Join(err, s.close()) }()
	if err = openAndAlloc(s, gpus[0]); err != nil {
		return err
	}

	a, err := startAgent(ctx, cfg.agent)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.Stop()) }()

	return errors.Join(
		a.runSteps(ctx, gpus, lateSteps(s, gpus)),
		a.checkCalls(ctx, "every call after the start reported once"),
		a.checkDrops(ctx, "nothing lost after a late start", 0),
	)
}

func checkWaitingAgent(ctx context.Context, cfg config) (err error) {
	if !hasGPUWithoutDriver() {
		fmt.Println("skip driver loaded after the agent started: no AMD GPU without a driver")
		return nil
	}

	if err = testmodule.Unload(ctx, driverName); err != nil {
		return err
	}
	a, err := startAgent(ctx, cfg.agent)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.Stop()) }()

	loaded := sample{memory: noSeries, busy: noSeries, bytes: count(mib), allocs: "1", waits: noSeries, errors: noSeries}
	return errors.Join(
		a.WaitForLog(ctx, "kfd: driver is not loaded, waiting for it", 1),
		a.checkLoad(ctx, cfg, 1, 1, loaded),
		a.checkCalls(ctx, "every call after the driver was loaded reported once"),
		a.checkDrops(ctx, "nothing lost after the driver was loaded", 0),
	)
}

func hasGPUWithoutDriver() bool {
	paths, _ := filepath.Glob("/sys/bus/pci/devices/*/vendor")

	return slices.ContainsFunc(paths, func(path string) bool {
		vendor, vendorErr := os.ReadFile(path)
		class, classErr := os.ReadFile(filepath.Join(filepath.Dir(path), "class"))
		if vendorErr != nil || classErr != nil || strings.TrimSpace(string(vendor)) != "0x1002" {
			return false
		}

		_, err := os.Lstat(filepath.Join(filepath.Dir(path), "driver"))
		return errors.Is(err, os.ErrNotExist) &&
			(strings.HasPrefix(string(class), "0x03") || strings.HasPrefix(string(class), "0x12"))
	})
}

func checkAgent(ctx context.Context, cfg config) error {
	if !testmodule.Loaded(driverName) {
		if err := cfg.loadDriver(); err != nil {
			return err
		}
	}

	gpus, err := findGPUs()
	if err != nil {
		return err
	}
	if err = checkEarlyAgent(ctx, cfg, gpus); err != nil {
		return err
	}

	if gpus, err = findGPUs(); err != nil {
		return err
	}

	return errors.Join(checkLateAgent(ctx, cfg, gpus), checkWaitingAgent(ctx, cfg))
}
