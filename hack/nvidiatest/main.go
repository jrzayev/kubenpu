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
	driverNvidia   = "nvidia"
	driverNvidiaRs = "nvidia_rs"
	moduleUvm      = "nvidia-uvm"

	mib          = 1 << 20
	maxMemoryMiB = 1024
	firstObject  = 0x5C000010
)

type config struct {
	driver    string
	modules   string
	agent     string
	memoryMiB uint64
	hold      time.Duration
	cost      string
	rounds    int
}

func (c config) validate() error {
	if c.driver != driverNvidia && c.driver != driverNvidiaRs {
		return fmt.Errorf("driver must be %s or %s, got %q", driverNvidia, driverNvidiaRs, c.driver)
	}

	if c.memoryMiB < 1 || c.memoryMiB > maxMemoryMiB {
		return fmt.Errorf("memory must be between 1 and %d MiB, got %d", maxMemoryMiB, c.memoryMiB)
	}

	if c.hold < 0 {
		return fmt.Errorf("hold must be >= 0, got %s", c.hold)
	}

	if c.agent != "" && c.modules == "" {
		return errors.New("agent needs the directory of the stub modules, set -modules")
	}

	if c.cost == "" {
		return nil
	}

	if c.agent != "" {
		return errors.New("cost cannot be measured together with the agent check")
	}

	if c.rounds < 1 || c.rounds > maxRounds {
		return fmt.Errorf("rounds must be between 1 and %d, got %d", maxRounds, c.rounds)
	}

	if _, err := parseMethods(c.cost, c.driver); err != nil {
		return err
	}

	return nil
}

func run(ctx context.Context, cfg config) (err error) {
	if cfg.modules != "" && !testmodule.Loaded(cfg.driver) {
		if err = testmodule.Load(cfg.modules, cfg.driver, ""); err != nil {
			return err
		}
	}

	gpu, err := findGPU()
	if err != nil {
		return err
	}

	s := &session{}
	defer func() { err = errors.Join(err, s.close()) }()

	if err = s.open(gpu); err != nil {
		return err
	}

	size, err := s.allocMemory(subdeviceHandle, firstObject, cfg.memoryMiB*mib, layout{access: true})
	if err != nil {
		return fmt.Errorf("allocate memory: %w", err)
	}

	fmt.Printf("%s: GPU %s, pid %d, %d MiB allocated\n", testagent.ReadyMessage, gpu, os.Getpid(), size/mib)
	testagent.Hold(ctx, cfg.hold)

	return nil
}

func main() {
	var cfg config

	flag.StringVar(&cfg.driver, "driver", driverNvidia, "stub driver to use: nvidia or nvidia_rs")
	flag.StringVar(&cfg.modules, "modules", "", "directory of the stub modules built from hack/nvidiatest/driver")
	flag.StringVar(&cfg.agent, "agent", "", "path of the agent binary, start it and check its metrics")
	flag.Uint64Var(&cfg.memoryMiB, "memory", 4, "MiB of GPU memory to allocate")
	flag.DurationVar(&cfg.hold, "hold", 10*time.Second, "how long to keep the memory allocated")
	flag.StringVar(&cfg.cost, "cost", "", "measure one allocation ioctl with these hooks: none,kprobe,fentry,tracepoint")
	flag.IntVar(&cfg.rounds, "rounds", 20, "rounds of 1000 calls for each hook")
	flag.Parse()

	if err := cfg.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	work := run
	switch {
	case cfg.cost != "":
		work = measureCost
	case cfg.agent != "":
		work = checkAgent
	}
	if err := work(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
