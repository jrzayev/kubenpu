package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
	"golang.org/x/sys/unix"
)

const (
	driverNvidia   = "nvidia"
	driverNvidiaRs = "nvidia_rs"

	moduleUvm     = "nvidia-uvm"
	unloadTimeout = 15 * time.Second
)

func moduleName(file string) string {
	return strings.ReplaceAll(file, "-", "_")
}

func moduleLoaded(file string) bool {
	info, err := os.Lstat(filepath.Join("/sys/module", moduleName(file)))
	return err == nil && info.IsDir()
}

func hasBTF(file string) bool {
	_, err := os.Stat(filepath.Join("/sys/kernel/btf", moduleName(file)))
	return err == nil
}

func loadModule(dir, file string) error {
	module, err := os.Open(filepath.Join(dir, file+".ko"))
	if err != nil {
		return fmt.Errorf("open module: %w", err)
	}
	defer func() { _ = module.Close() }()

	if err = unix.FinitModule(int(module.Fd()), "", 0); err != nil {
		return fmt.Errorf("load module %s: %w", file, err)
	}

	return nil
}

func unloadModule(ctx context.Context, file string) error {
	deadline := time.Now().Add(unloadTimeout)

	for {
		err := unix.DeleteModule(moduleName(file), unix.O_NONBLOCK)
		if err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EBUSY) && !errors.Is(err, unix.EWOULDBLOCK) {
			return fmt.Errorf("unload module %s: %w", file, err)
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fmt.Errorf("module %s is still in use after %s: %w", file, unloadTimeout, err)
		}

		testagent.Hold(ctx, testagent.PollInterval)
	}
}
