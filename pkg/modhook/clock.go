package modhook

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func ClockNs(clock int32) (uint64, error) {
	var now unix.Timespec

	if err := unix.ClockGettime(clock, &now); err != nil {
		return 0, fmt.Errorf("failed to read clock %d: %w", clock, err)
	}

	ns := now.Nano()
	if ns < 0 {
		return 0, fmt.Errorf("clock %d is negative", clock)
	}

	return uint64(ns), nil
}
