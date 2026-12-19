//
// Created by Javid Rzayev on 12.08.26.
//

package podmap

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

type cacheEntry struct {
	info     ContainerInfo
	storedAt time.Time
}

type PodMap struct {
	index *Index
	cri   *CRIClient

	mu       sync.RWMutex
	cache    map[uint64]cacheEntry
	cacheTTL time.Duration

	cgroupIndexRebuilds atomic.Uint64
}

func NewPodMap(cgroupRoot string, criSocket string,
	interval time.Duration, criTimeout time.Duration,
	cacheTTL time.Duration) (*PodMap, error) {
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
		cache:    make(map[uint64]cacheEntry),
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
		return entry.info, nil
	}

	ids, err := p.index.ParseCgroupToIDs(cgroupID)
	if errors.Is(err, ErrNotIndexed) {
		rebuilt, rerr := p.index.RebuildCgroupIndex(cgroupID)
		if rerr != nil {
			return ContainerInfo{}, fmt.Errorf("rebuild cgroup index: %w", rerr)
		}

		if !rebuilt {
			return ContainerInfo{}, err
		}

		p.cgroupIndexRebuilds.Add(1)
		p.pruneCache()

		ids, err = p.index.ParseCgroupToIDs(cgroupID)
		if err != nil {
			return ContainerInfo{}, fmt.Errorf("parse cgroup %d after rebuild: %w", cgroupID, err)
		}
	} else if err != nil {
		return ContainerInfo{}, fmt.Errorf("parse cgroup %d: %w", cgroupID, err)
	}

	info, err := p.cri.ContainerNames(ids.ContainerID)
	if err != nil {
		return ContainerInfo{}, fmt.Errorf("get container info for cgroup %d: %w", cgroupID, err)
	}

	p.mu.Lock()
	p.cache[cgroupID] = cacheEntry{info: info, storedAt: time.Now()}
	p.mu.Unlock()

	return info, nil
}

func (p *PodMap) ListContainers() (map[ContainerInfo]struct{}, error) {
	return p.cri.ListContainers()
}

func (p *PodMap) pruneCache() {
	p.mu.Lock()
	defer p.mu.Unlock()

	for id := range p.cache {
		if _, err := p.index.Lookup(id); err != nil {
			delete(p.cache, id)
		}
	}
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
