package podmap

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	containerIDLength      = 64
	shortContainerIDLength = 12

	unknownName = "unknown"

	hostCacheTTL   = 5 * time.Second
	hostCacheLimit = 4096
)

type processKey struct {
	cgroupID uint64
	tgid     uint32
}

type HostMap struct {
	index    *Index
	procRoot string

	mu        sync.RWMutex
	cache     map[processKey]cacheEntry
	cleanedAt time.Time

	cgroupIndexRebuilds atomic.Uint64
}

func unitFromCgroupPath(cgroupPath string) string {
	parts := strings.Split(path.Clean(cgroupPath), "/")

	for i := len(parts) - 1; i >= 0; i-- {
		part := parts[i]

		if strings.HasSuffix(part, ".service") ||
			strings.HasSuffix(part, ".scope") {
			return part
		}
	}

	return ""
}

func unitName(unit string) string {
	if unit == "" {
		return ""
	}

	isScope := strings.HasSuffix(unit, ".scope")
	if isScope && strings.HasPrefix(unit, "app-") {
		unit = strings.TrimSuffix(unit, ".scope")
		parts := strings.Split(unit, "-")

		if len(parts) < 3 {
			return ""
		}

		unit = parts[len(parts)-2]
	} else {
		unit = strings.TrimSuffix(unit, ".service")
		unit = strings.TrimSuffix(unit, ".scope")
	}

	unit = strings.ReplaceAll(unit, `\x2d`, "-")
	if isScope {
		unit = shortenContainerID(unit)
	}

	return unit
}

func shortenContainerID(name string) string {
	start := strings.LastIndex(name, "-") + 1
	if id := name[start:]; len(id) != containerIDLength || !isHex(id) {
		return name
	}

	return name[:start+shortContainerIDLength]
}

func processName(procRoot string, tgid uint32) string {
	commPath := filepath.Join(
		procRoot,
		strconv.FormatUint(uint64(tgid), 10),
		"comm",
	)

	data, err := os.ReadFile(commPath)
	if err != nil {
		return unknownName
	}

	name := strings.TrimSuffix(string(data), "\n")
	if name == "" {
		return unknownName
	}

	return name
}

func hostContainerInfo(procRoot, cgroupPath string, tgid uint32) ContainerInfo {
	name := unitName(unitFromCgroupPath(cgroupPath))
	if name == "" {
		name = unknownName
	}

	return ContainerInfo{
		Namespace:     "_host",
		PodName:       name,
		ContainerName: processName(procRoot, tgid),
	}
}

func NewHostMap(cgroupRoot, procRoot string, interval time.Duration) (*HostMap, error) {
	if cgroupRoot == "" {
		return nil, errors.New("cgroup root is empty")
	}

	if procRoot == "" {
		return nil, errors.New("proc root is empty")
	}

	if interval <= 0 {
		return nil, errors.New("interval must be positive")
	}

	index, err := BuildCgroupIndex(cgroupRoot, interval)
	if err != nil {
		return nil, fmt.Errorf("build cgroup index: %w", err)
	}

	return &HostMap{
		index:    index,
		procRoot: procRoot,
	}, nil
}

func (h *HostMap) ContainerInfo(cgroupID uint64, tgid uint32) (ContainerInfo, error) {
	if cgroupID == 0 {
		return ContainerInfo{}, errors.New("cgroup ID is empty")
	}

	key := processKey{cgroupID: cgroupID, tgid: tgid}
	h.mu.RLock()
	entry, ok := h.cache[key]
	h.mu.RUnlock()

	if ok && time.Since(entry.storedAt) < hostCacheTTL {
		return entry.info, nil
	}

	cgroupPath, err := h.index.Lookup(cgroupID)

	if errors.Is(err, ErrNotIndexed) {
		rebuilt, rerr := h.index.RebuildCgroupIndex(cgroupID)
		if rerr != nil {
			return ContainerInfo{}, fmt.Errorf("rebuild cgroup index: %w", rerr)
		}

		if !rebuilt {
			return ContainerInfo{}, ErrNotIndexed
		}

		h.cgroupIndexRebuilds.Add(1)

		cgroupPath, err = h.index.Lookup(cgroupID)
	}

	if err != nil {
		return ContainerInfo{}, fmt.Errorf("lookup cgroup %d: %w", cgroupID, err)
	}

	info := hostContainerInfo(h.procRoot, cgroupPath, tgid)
	if info.ContainerName == unknownName {
		if ok {
			return entry.info, nil
		}
		return info, nil
	}
	h.store(key, info)

	return info, nil
}

func (h *HostMap) store(key processKey, info ContainerInfo) {
	now := time.Now()

	h.mu.Lock()
	defer h.mu.Unlock()

	if now.Sub(h.cleanedAt) >= hostCacheTTL {
		cache := make(map[processKey]cacheEntry)
		for process, entry := range h.cache {
			if now.Sub(entry.storedAt) < hostCacheTTL {
				cache[process] = entry
			}
		}
		h.cache, h.cleanedAt = cache, now
	}
	if len(h.cache) >= hostCacheLimit {
		h.cache = make(map[processKey]cacheEntry)
	}

	h.cache[key] = cacheEntry{info: info, storedAt: now}
}

func (h *HostMap) CgroupIndexRebuilds() uint64 {
	return h.cgroupIndexRebuilds.Load()
}

func (h *HostMap) ListContainers() (map[ContainerInfo]struct{}, error) {
	entries, err := os.ReadDir(h.procRoot)
	if err != nil {
		return nil, fmt.Errorf("read proc root: %w", err)
	}

	containers := make(map[ContainerInfo]struct{})

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		pid, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue
		}

		cgroupPath := filepath.Join(
			h.procRoot,
			entry.Name(),
			"cgroup",
		)

		data, err := os.ReadFile(cgroupPath)
		if err != nil {
			continue
		}

		var processCgroup string

		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "0::") {
				processCgroup = strings.TrimPrefix(line, "0::")
				break
			}
		}

		if processCgroup == "" {
			continue
		}

		info := hostContainerInfo(
			h.procRoot,
			processCgroup,
			uint32(pid),
		)

		containers[info] = struct{}{}
	}

	return containers, nil
}
