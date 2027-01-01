//
// Created by Javid Rzayev on 12.08.26.
//

package podmap

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const podCacheLimit = 4096

type cacheEntry struct {
	info     ContainerInfo
	storedAt time.Time
}

type podEntry struct {
	cacheEntry
	err error
}

type aged interface {
	age(now time.Time) time.Duration
}

type pathLookup func(cgroupID uint64) (path string, ok bool)

type PodMap struct {
	index *Index
	cri   *CRIClient
	paths pathLookup

	mu        sync.RWMutex
	cache     map[uint64]podEntry
	cacheTTL  time.Duration
	cleanedAt time.Time

	cgroupIndexRebuilds atomic.Uint64
}

func (e cacheEntry) age(now time.Time) time.Duration {
	return now.Sub(e.storedAt)
}

func freshEntries[K comparable, E aged](entries map[K]E, now time.Time, ttl time.Duration) map[K]E {
	fresh := make(map[K]E)
	for key, entry := range entries {
		if entry.age(now) < ttl {
			fresh[key] = entry
		}
	}

	return fresh
}

func NewPodMap(cgroupRoot string, criSocket string,
	interval time.Duration, criTimeout time.Duration,
	cacheTTL time.Duration, paths pathLookup) (*PodMap, error) {
	if cgroupRoot == "" {
		return nil, errors.New("cgroup root is empty")
	}

	if criSocket == "" {
		return nil, errors.New("CRI socket is empty")
	}

	if interval <= 0 {
		return nil, errors.New("interval must be positive")
	}

	if cacheTTL <= 0 {
		return nil, errors.New("cache TTL must be positive")
	}

	index, err := BuildCgroupIndex(cgroupRoot, interval)
	if err != nil {
		return nil, fmt.Errorf("build cgroup index: %w", err)
	}

	cri, err := NewCRIClient(criSocket, criTimeout)
	if err != nil {
		return nil, fmt.Errorf("create CRI client: %w", err)
	}

	return &PodMap{
		index:    index,
		cri:      cri,
		paths:    paths,
		cacheTTL: cacheTTL,
	}, nil
}

func (p *PodMap) ContainerInfo(cgroupID uint64) (ContainerInfo, error) {
	if cgroupID == 0 {
		return ContainerInfo{}, errors.New("cgroup ID is empty")
	}

	p.mu.RLock()
	entry, ok := p.cache[cgroupID]
	p.mu.RUnlock()

	if ok && time.Since(entry.storedAt) < p.cacheTTL {
		return entry.info, entry.err
	}

	ids, err := p.containerIDs(cgroupID)
	if err != nil {
		return ContainerInfo{}, err
	}

	info, err := p.cri.ContainerNames(ids.ContainerID)
	if err != nil {
		return ContainerInfo{}, fmt.Errorf("get container info for cgroup %d: %w", cgroupID, err)
	}
	p.store(cgroupID, info, nil)

	return info, nil
}

func (p *PodMap) containerIDs(cgroupID uint64) (*ToIDs, error) {
	ids, err := p.index.ParseCgroupToIDs(cgroupID)
	if errors.Is(err, ErrNotIndexed) {
		if path, ok := p.paths(cgroupID); ok {
			return p.parseKeptPath(cgroupID, path)
		}

		rebuilt, rerr := p.index.RebuildCgroupIndex(cgroupID)
		if rerr != nil {
			return nil, fmt.Errorf("rebuild cgroup index: %w", rerr)
		}

		if !rebuilt {
			return nil, err
		}

		p.cgroupIndexRebuilds.Add(1)

		ids, err = p.index.ParseCgroupToIDs(cgroupID)
	}
	if err != nil {
		return nil, fmt.Errorf("parse cgroup %d: %w", cgroupID, err)
	}

	return ids, nil
}

func (p *PodMap) parseKeptPath(cgroupID uint64, path string) (*ToIDs, error) {
	ids, err := parseCgroupPath(p.index.root, filepath.Join(p.index.root, path))
	if err != nil {
		err = fmt.Errorf("parse cgroup %d: %w", cgroupID, err)
		p.store(cgroupID, ContainerInfo{}, err)
		return nil, err
	}

	return ids, nil
}

func (p *PodMap) store(cgroupID uint64, info ContainerInfo, err error) {
	now := time.Now()

	p.mu.Lock()
	defer p.mu.Unlock()

	if now.Sub(p.cleanedAt) >= p.cacheTTL {
		p.cache, p.cleanedAt = freshEntries(p.cache, now, p.cacheTTL), now
	}
	if len(p.cache) >= podCacheLimit {
		p.cache = make(map[uint64]podEntry)
	}

	p.cache[cgroupID] = podEntry{cacheEntry: cacheEntry{info: info, storedAt: now}, err: err}
}

func (p *PodMap) ListContainers() (map[ContainerInfo]struct{}, error) {
	return p.cri.ListContainers()
}

func (p *PodMap) CgroupIndexRebuilds() uint64 {
	return p.cgroupIndexRebuilds.Load()
}

func (p *PodMap) Close() error {
	if p == nil || p.cri == nil {
		return nil
	}

	return p.cri.Close()
}
