package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
	"github.com/jrzayev/kubenpu/hack/internal/testmodule"
)

const (
	driverName = "amdgpu"

	mib           = 1 << 20
	maxMemoryMiB  = 1024
	maxPercent    = 100
	maxPartitions = 8
	inheritedFile = 3
)

type config struct {
	modules    string
	agent      string
	partitions int
	memoryMiB  uint64
	busy       uint
	inherited  bool
	hold       time.Duration
}

func (c config) validate() error {
	if c.partitions < 1 || c.partitions > maxPartitions {
		return fmt.Errorf("partitions must be between 1 and %d, got %d", maxPartitions, c.partitions)
	}

	if c.memoryMiB < 1 || c.memoryMiB > maxMemoryMiB {
		return fmt.Errorf("memory must be between 1 and %d MiB, got %d", maxMemoryMiB, c.memoryMiB)
	}

	if c.busy > maxPercent {
		return fmt.Errorf("busy must be between 0 and %d percent, got %d", maxPercent, c.busy)
	}

	if c.hold < 0 {
		return fmt.Errorf("hold must be >= 0, got %s", c.hold)
	}

	if c.agent != "" && c.modules == "" {
		return errors.New("agent needs the directory of the stub module, set -modules")
	}

	return nil
}

func (c config) loadDriver() error {
	return testmodule.Load(c.modules, driverName, fmt.Sprintf("partitions=%d", c.partitions))
}

func run(ctx context.Context, cfg config) (err error) {
	if cfg.modules != "" && !testmodule.Loaded(driverName) {
		if err = cfg.loadDriver(); err != nil {
			return err
		}
	}

	gpus, err := findGPUs()
	if err != nil {
		return err
	}

	s := &session{}
	defer func() { err = errors.Join(err, s.close()) }()

	if err = s.open(); err != nil {
		return err
	}
	if _, err = s.alloc(gpus[0], cfg.memoryMiB*mib, flagVRAM); err != nil {
		return fmt.Errorf("allocate memory: %w", err)
	}
	if _, err = s.createQueue(gpus[0], uint32(min(cfg.busy, maxPercent))); err != nil {
		return fmt.Errorf("create queue: %w", err)
	}

	fmt.Printf("%s: GPU %s, pid %d, %d MiB allocated, %d%% busy\n",
		testagent.ReadyMessage, gpus[0].address, os.Getpid(), cfg.memoryMiB, cfg.busy)
	testagent.Hold(ctx, cfg.hold)

	return nil
}

func useInherited(ctx context.Context, cfg config) error {
	s := &session{fd: inheritedFile}
	if err := s.version(); !errors.Is(err, syscall.EBADF) {
		return fmt.Errorf("call with the device of the parent process: got error %w, want %w", err, syscall.EBADF)
	}

	fmt.Println(testagent.ReadyMessage)
	testagent.Hold(ctx, cfg.hold)

	return s.close()
}

func main() {
	var cfg config

	flag.StringVar(&cfg.modules, "modules", "", "directory of the stub module built from hack/kfdtest/driver")
	flag.StringVar(&cfg.agent, "agent", "", "path of the agent binary, start it and check its metrics")
	flag.IntVar(&cfg.partitions, "partitions", 1, "partitions of a GPU, when the stub module is loaded")
	flag.Uint64Var(&cfg.memoryMiB, "memory", 4, "MiB of GPU memory to allocate")
	flag.UintVar(&cfg.busy, "busy", 50, "percent of the compute units that are busy")
	flag.BoolVar(&cfg.inherited, "inherited", false, "call the driver with the device that the parent process opened")
	flag.DurationVar(&cfg.hold, "hold", 10*time.Second, "how long to keep the memory allocated")
	flag.Parse()

	if err := cfg.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	work := run
	switch {
	case cfg.inherited:
		work = useInherited
	case cfg.agent != "":
		work = checkAgent
	}
	if err := work(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
