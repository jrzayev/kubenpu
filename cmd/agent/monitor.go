package main

import (
	"context"
	"time"

	"github.com/jrzayev/kubenpu/pkg/modhook"
)

func runMonitor(ctx context.Context, interval time.Duration, update func(now time.Time), read func()) {
	updates := time.NewTicker(modhook.PollInterval)
	defer updates.Stop()

	reads := time.NewTicker(interval)
	defer reads.Stop()

	read()

	for {
		select {
		case <-ctx.Done():
			return
		case <-updates.C:
			update(time.Now())
		case <-reads.C:
			read()
		}
	}
}
