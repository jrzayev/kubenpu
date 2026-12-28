package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	syncobjWaitCmd = 0xC02864C3
	batchSize      = 1000
	batchesPerSec  = 100
)

type config struct {
	dev      string
	workers  int
	duration time.Duration
	rate     int
}

func (c config) validate() error {
	if c.dev == "" {
		return errors.New("dev must not be empty")
	}

	if c.workers < 1 {
		return fmt.Errorf("workers must be >= 1, got %d", c.workers)
	}

	if c.duration <= 0 {
		return fmt.Errorf("duration must be > 0, got %s", c.duration)
	}

	if c.rate < 0 {
		return fmt.Errorf("rate must be >= 0, got %d", c.rate)
	}

	return nil
}

type totals struct {
	calls      atomic.Uint64
	errors     atomic.Uint64
	firstErrno atomic.Uintptr
}

type worker struct {
	fd     uintptr
	arg    [40]byte
	calls  uint64
	errors uint64
	totals *totals
}

func (w *worker) send(n uint64) {
	for range n {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, w.fd, syncobjWaitCmd, uintptr(unsafe.Pointer(&w.arg[0])))
		if errno != 0 {
			if w.errors == 0 {
				w.totals.firstErrno.CompareAndSwap(0, uintptr(errno))
			}
			w.errors++
		}
	}
	w.calls += n
}

func (w *worker) runUnlimited(ctx context.Context, deadline time.Time) {
	for ctx.Err() == nil && time.Now().Before(deadline) {
		w.send(batchSize)
	}
}

func (w *worker) runLimited(ctx context.Context, start time.Time, duration time.Duration, rate int) {
	batch := float64(max(1, rate/batchesPerSec))

	for ctx.Err() == nil {
		elapsed := min(time.Since(start), duration)

		due := uint64(elapsed.Seconds() * float64(rate))
		if due > w.calls {
			w.send(min(due-w.calls, batchSize))
		}

		if elapsed == duration {
			return
		}

		next := time.Duration((float64(w.calls) + batch) / float64(rate) * float64(time.Second))
		sleep(ctx, time.Until(start.Add(min(next, duration))))
	}
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}

	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func storm(ctx context.Context, fd uintptr, cfg config, t *totals) time.Duration {
	var wg sync.WaitGroup

	start := time.Now()
	deadline := start.Add(cfg.duration)

	for range cfg.workers {
		wg.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			w := &worker{fd: fd, totals: t}
			if cfg.rate == 0 {
				w.runUnlimited(ctx, deadline)
			} else {
				w.runLimited(ctx, start, cfg.duration, cfg.rate)
			}

			t.calls.Add(w.calls)
			t.errors.Add(w.errors)
		})
	}

	wg.Wait()

	return time.Since(start)
}

func resultLine(workers int, elapsed time.Duration, calls, errs uint64) string {
	perSecond := 0.0
	if elapsed > 0 {
		perSecond = float64(calls) / elapsed.Seconds()
	}

	return fmt.Sprintf("workers %d, %.1fs: %d calls, %.0f calls/s, errors %d",
		workers, elapsed.Seconds(), calls, perSecond, errs)
}

func errnoName(errno syscall.Errno) string {
	if name := unix.ErrnoName(errno); name != "" {
		return name
	}

	return fmt.Sprintf("errno %d", uintptr(errno))
}

func run(cfg config) error {
	fd, err := unix.Open(cfg.dev, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", cfg.dev, err)
	}
	defer func() {
		if cerr := unix.Close(fd); cerr != nil {
			fmt.Fprintf(os.Stderr, "close %s: %v\n", cfg.dev, cerr)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var t totals
	elapsed := storm(ctx, uintptr(fd), cfg, &t)

	calls, errs := t.calls.Load(), t.errors.Load()
	fmt.Println(resultLine(cfg.workers, elapsed, calls, errs))

	if errs > 0 {
		fmt.Println("first error:", errnoName(syscall.Errno(t.firstErrno.Load())))
	}

	if calls > 0 && errs == calls {
		return errors.New("every call failed")
	}

	return nil
}

func main() {
	var cfg config
	flag.StringVar(&cfg.dev, "dev", "/dev/dri/renderD128", "DRM device node")
	flag.IntVar(&cfg.workers, "workers", 1, "number of workers")
	flag.DurationVar(&cfg.duration, "duration", 10*time.Second, "how long to run")
	flag.IntVar(&cfg.rate, "rate", 0, "calls per second for each worker, 0 means no limit")
	flag.Parse()

	if err := cfg.validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
