package main

import (
	"context"
	"time"

	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/jrzayev/kubenpu/pkg/podmap"
)

const (
	pruneInterval   = time.Minute
	seriesRetention = 5 * time.Minute
)

func pruneSeries(ctx context.Context, collector *metrics.Collector,
	listContainers func() (map[podmap.ContainerInfo]struct{}, error), checkDevices func()) {
	ticker := time.NewTicker(pruneInterval)
	defer ticker.Stop()

	listErrors := newRateLimitedLogger(errorLogInterval)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		if err := pruneOnce(collector, listContainers, time.Now()); err != nil {
			listErrors.Print(err)
		}
		checkDevices()
	}
}

func pruneOnce(collector *metrics.Collector,
	listContainers func() (map[podmap.ContainerInfo]struct{}, error), now time.Time) error {
	containers, err := listContainers()
	if err != nil {
		return err
	}

	live := make(map[metrics.Container]struct{}, len(containers))
	for info := range containers {
		live[metricsContainer(info)] = struct{}{}
		live[metrics.Container{Namespace: info.Namespace, Pod: info.PodName}] = struct{}{}
	}

	collector.PruneContainers(live, now, seriesRetention)
	return nil
}
