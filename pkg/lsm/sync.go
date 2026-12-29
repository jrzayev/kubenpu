package lsm

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/jrzayev/kubenpu/pkg/podmap"
)

const (
	pollInterval   = time.Second
	reconnectDelay = time.Second
	resyncInterval = 5 * time.Second
	podRetention   = 5 * time.Minute
)

var ErrPodCgroupNotFound = errors.New("cgroup of a running pod not found")
var ErrNoPodMatched = errors.New("no pod of the CRI runtime runs in its cgroup under kubepods, check the CRI socket and the cgroup driver")

type Runtime interface {
	ListSandboxes(ctx context.Context) ([]podmap.Sandbox, error)
	WatchContainerEvents(ctx context.Context, notify func()) error
}

type Store interface {
	SetKubepods(cgroupID uint64) error
	DeleteKubepods(cgroupID uint64) error
	SetPod(cgroupID uint64, allowed bool) error
	DeletePod(cgroupID uint64) error
}

type podEntry struct {
	info   podmap.ContainerInfo
	goneAt time.Time
}

type Syncer struct {
	policy     Policy
	runtime    Runtime
	store      Store
	cgroupRoot string

	kubepods map[uint64]struct{}
	pods     map[uint64]bool

	mu       sync.RWMutex
	podInfos map[uint64]podEntry
}

func NewSyncer(policy Policy, runtime Runtime, store Store, cgroupRoot string) *Syncer {
	return &Syncer{
		policy:     policy,
		runtime:    runtime,
		store:      store,
		cgroupRoot: cgroupRoot,
		kubepods:   make(map[uint64]struct{}),
		pods:       make(map[uint64]bool),
		podInfos:   make(map[uint64]podEntry),
	}
}

func (s *Syncer) Sync(ctx context.Context) error {
	sandboxes, err := s.runtime.ListSandboxes(ctx)
	if err != nil {
		return err
	}

	cgroups, err := podmap.FindPodCgroups(s.cgroupRoot)
	if err != nil {
		return err
	}

	var errs []error
	matched := false

	pods := make(map[uint64]bool, len(sandboxes))
	infos := make(map[uint64]podmap.ContainerInfo, len(sandboxes))
	for _, sandbox := range sandboxes {
		ids := cgroups.Pods[sandbox.UID]
		if len(ids) == 0 && sandbox.Ready {
			errs = append(errs, fmt.Errorf("%w: %s/%s", ErrPodCgroupNotFound, sandbox.Namespace, sandbox.Name))
		}

		if cgroups.Populated[sandbox.UID] {
			matched = true
		}

		for _, id := range ids {
			pods[id] = s.policy.Allows(sandbox.Namespace)
			infos[id] = podmap.ContainerInfo{Namespace: sandbox.Namespace, PodName: sandbox.Name}
		}
	}

	if !matched && len(cgroups.Pods)+len(errs) > 0 {
		return fmt.Errorf("%w: sandboxes=%d pod cgroups=%d", ErrNoPodMatched, len(sandboxes), len(cgroups.Pods))
	}

	s.updatePodInfos(infos, time.Now())

	if err = s.applyKubepods(cgroups.Kubepods); err != nil {
		return err
	}

	if err = s.applyPods(pods); err != nil {
		return err
	}

	return errors.Join(errs...)
}

func (s *Syncer) updatePodInfos(infos map[uint64]podmap.ContainerInfo, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, info := range infos {
		s.podInfos[id] = podEntry{info: info}
	}

	for id, entry := range s.podInfos {
		if _, ok := infos[id]; ok {
			continue
		}

		if entry.goneAt.IsZero() {
			entry.goneAt = now
			s.podInfos[id] = entry
			continue
		}

		if now.Sub(entry.goneAt) >= podRetention {
			delete(s.podInfos, id)
		}
	}
}

func (s *Syncer) PodInfo(cgroupID uint64) (podmap.ContainerInfo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.podInfos[cgroupID]
	return entry.info, ok
}

func (s *Syncer) applyKubepods(ids []uint64) error {
	var errs []error

	live := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		live[id] = struct{}{}

		if _, ok := s.kubepods[id]; ok {
			continue
		}

		if err := s.store.SetKubepods(id); err != nil {
			errs = append(errs, err)
			continue
		}
		s.kubepods[id] = struct{}{}
	}

	for id := range s.kubepods {
		if _, ok := live[id]; ok {
			continue
		}

		if err := s.store.DeleteKubepods(id); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(s.kubepods, id)
	}

	return errors.Join(errs...)
}

func (s *Syncer) applyPods(pods map[uint64]bool) error {
	var errs []error

	for id := range s.pods {
		if _, ok := pods[id]; ok {
			continue
		}

		if err := s.store.DeletePod(id); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(s.pods, id)
	}

	for id, allowed := range pods {
		if current, ok := s.pods[id]; ok && current == allowed {
			continue
		}

		if err := s.store.SetPod(id, allowed); err != nil {
			errs = append(errs, err)
			continue
		}
		s.pods[id] = allowed
	}

	return errors.Join(errs...)
}

func (s *Syncer) Run(ctx context.Context, report func(error)) {
	for ctx.Err() == nil {
		err := s.watch(ctx, report)
		if ctx.Err() != nil {
			return
		}

		if errors.Is(err, podmap.ErrEventsNotSupported) {
			log.Printf("lsm: %v, listing pods every %s", err, pollInterval)
			_ = s.resyncEvery(ctx, pollInterval, nil, nil, report)
			return
		}

		report(fmt.Errorf("lsm: %w", err))

		select {
		case <-ctx.Done():
		case <-time.After(reconnectDelay):
		}
	}
}

func (s *Syncer) watch(ctx context.Context, report func(error)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	changed := make(chan struct{}, 1)
	stopped := make(chan error, 1)

	go func() {
		stopped <- s.runtime.WatchContainerEvents(ctx, func() {
			select {
			case changed <- struct{}{}:
			default:
			}
		})
	}()

	return s.resyncEvery(ctx, resyncInterval, changed, stopped, report)
}

func (s *Syncer) resyncEvery(ctx context.Context, interval time.Duration,
	changed <-chan struct{}, stopped <-chan error, report func(error)) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		if err := s.Sync(ctx); err != nil && ctx.Err() == nil {
			report(fmt.Errorf("lsm: %w", err))
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-stopped:
			return err
		case <-changed:
		case <-ticker.C:
		}
	}
}
