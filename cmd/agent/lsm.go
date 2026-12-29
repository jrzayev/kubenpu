package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/jrzayev/kubenpu/pkg/config"
	"github.com/jrzayev/kubenpu/pkg/lsm"
	"github.com/jrzayev/kubenpu/pkg/podmap"
)

type accessControl struct {
	tracer *lsm.Tracer
	syncer *lsm.Syncer
	cri    *podmap.CRIClient
	stop   context.CancelFunc
	done   chan struct{}
}

func startLSM(cfg config.Config, policy lsm.Policy, devices map[deviceNode]deviceMeta, debug bool) (*accessControl, error) {
	tracer, err := lsm.New(policy, debug)
	if err != nil {
		return nil, err
	}

	for node := range devices {
		if err = tracer.AddDevice(node.major, node.minor); err != nil {
			return nil, errors.Join(err, tracer.Close())
		}
	}

	cri, err := podmap.NewCRIClient(cfg.CriSocketPath, cfg.CriTimeout)
	if err != nil {
		return nil, errors.Join(err, tracer.Close())
	}

	ctx, stop := context.WithCancel(context.Background())
	syncer := lsm.NewSyncer(policy, cri, tracer, cfg.CgroupRootPath)
	a := &accessControl{tracer: tracer, syncer: syncer, cri: cri, stop: stop, done: make(chan struct{})}

	err = syncer.Sync(ctx)
	if errors.Is(err, lsm.ErrPodCgroupNotFound) {
		log.Printf("lsm: %v", err)
		err = nil
	}
	if err == nil {
		err = tracer.Attach()
	}
	if err != nil {
		close(a.done)
		return nil, errors.Join(err, a.Close())
	}

	if names := unprotectedDevices(devices, cfg.SysfsDriPath, cfg.SysfsAccelPath); len(names) > 0 {
		log.Printf("lsm: no access control for %s: not found in %s or %s, or the driver is not supported",
			strings.Join(names, ", "), cfg.DriPath, cfg.AccelPath)
	}

	go func() {
		defer close(a.done)
		syncer.Run(ctx, newRateLimitedLogger(errorLogInterval).Print)
	}()

	return a, nil
}

func unprotectedDevices(devices map[deviceNode]deviceMeta, sysfsPaths ...string) []string {
	var names []string

	for _, sysfsPath := range sysfsPaths {
		files, _ := filepath.Glob(filepath.Join(sysfsPath, "*", "dev"))
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				continue
			}

			var node deviceNode
			if _, err = fmt.Sscanf(string(data), "%d:%d", &node.major, &node.minor); err != nil {
				continue
			}

			if _, ok := devices[node]; !ok {
				names = append(names, filepath.Base(filepath.Dir(file)))
			}
		}
	}

	return names
}

func (a *accessControl) Close() error {
	a.stop()
	<-a.done

	return errors.Join(a.tracer.Close(), a.cri.Close())
}
