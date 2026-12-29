package podmap

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

var ErrNotPod = errors.New("cgroup is not a kubernetes pod")
var ErrNotIndexed = errors.New("cgroup not found in index")
var ErrNoKubepods = errors.New("kubepods cgroup not found")

var kubepodsNames = []string{"kubepods.slice", "kubepods"}

type ToIDs struct {
	PodUID      string
	ContainerID string
}

type PodCgroups struct {
	Kubepods  []uint64
	Pods      map[string][]uint64
	Populated map[string]bool
}

type Index struct {
	mu       sync.RWMutex
	byInode  map[uint64]string
	missed   map[uint64]time.Time
	root     string
	interval time.Duration
}

func parseCgroupPath(path string) (*ToIDs, error) {
	if !strings.Contains(path, "kubepods") {
		return nil, ErrNotPod
	}

	parts := strings.Split(filepath.ToSlash(path), "/")
	isKubepods := false
	for i, part := range parts {
		if !isKubepods {
			if !strings.HasPrefix(part, "kubepods") {
				continue
			}
			isKubepods = true
		}
		podUID, ok := podUIDFromPart(part)
		if !ok {
			continue
		}
		if i+1 >= len(parts) || parts[i+1] == "" {
			return nil, fmt.Errorf("container ID not found in cgroup path %q", path)
		}
		containerID, err := containerIDFromPart(parts[i+1])
		if err != nil {
			return nil, fmt.Errorf("%w in cgroup path %q", err, path)
		}
		return &ToIDs{PodUID: podUID, ContainerID: containerID}, nil
	}
	return nil, fmt.Errorf("pod UID not found in %q", path)
}

func buildCgroupInodeMap(root string) (map[uint64]string, error) {
	byInode := make(map[uint64]string)

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}

		if !d.IsDir() {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}

		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}

		byInode[stat.Ino] = path
		return nil
	})
	if err != nil {
		return nil, err
	}

	return byInode, nil
}

func BuildCgroupIndex(root string, interval time.Duration) (*Index, error) {
	byInode, err := buildCgroupInodeMap(root)
	if err != nil {
		return nil, err
	}

	return &Index{
		byInode:  byInode,
		missed:   make(map[uint64]time.Time),
		root:     root,
		interval: interval,
	}, nil
}

func (idx *Index) RebuildCgroupIndex(cgroupID uint64) (bool, error) {
	idx.mu.Lock()
	defer idx.mu.Unlock()

	now := time.Now()
	if missedAt, ok := idx.missed[cgroupID]; ok && now.Sub(missedAt) < idx.interval {
		return false, nil
	}

	byInode, err := buildCgroupInodeMap(idx.root)
	if err != nil {
		return false, err
	}
	idx.byInode = byInode

	for id, missedAt := range idx.missed {
		if now.Sub(missedAt) >= idx.interval {
			delete(idx.missed, id)
		}
	}

	if _, ok := byInode[cgroupID]; !ok {
		idx.missed[cgroupID] = now
	}

	return true, nil
}

func (idx *Index) Lookup(inode uint64) (string, error) {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	path, ok := idx.byInode[inode]
	if !ok {
		return "", ErrNotIndexed
	}

	return path, nil
}

func (idx *Index) ParseCgroupToIDs(cgroupID uint64) (*ToIDs, error) {
	path, err := idx.Lookup(cgroupID)
	if err != nil {
		return nil, err
	}

	return parseCgroupPath(path)
}

func podUIDFromPart(part string) (string, bool) {
	if strings.HasPrefix(part, "kubepods-") && strings.HasSuffix(part, ".slice") {
		_, uid, ok := strings.Cut(strings.TrimSuffix(part, ".slice"), "-pod")
		if !ok || uid == "" {
			return "", false
		}
		return strings.ReplaceAll(uid, "_", "-"), true
	}

	if uid, ok := strings.CutPrefix(part, "pod"); ok && uid != "" {
		return uid, true
	}

	return "", false
}

func containerIDFromPart(part string) (string, error) {
	id := strings.TrimSuffix(part, ".scope")
	if idx := strings.LastIndex(id, "-"); idx != -1 {
		id = id[idx+1:]
	}

	if !isHex(id) {
		return "", fmt.Errorf("invalid container cgroup %q", part)
	}

	return id, nil
}

func isHex(s string) bool {
	if s == "" {
		return false
	}

	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

func FindPodCgroups(root string) (PodCgroups, error) {
	paths, err := kubepodsPaths(root)
	if err != nil {
		return PodCgroups{}, err
	}

	cgroups := PodCgroups{Pods: make(map[string][]uint64), Populated: make(map[string]bool)}

	for _, path := range paths {
		if err = cgroups.scan(path); err != nil {
			return PodCgroups{}, fmt.Errorf("scan kubepods cgroup %q: %w", path, err)
		}
	}

	return cgroups, nil
}

func kubepodsPaths(root string) ([]string, error) {
	var paths []string

	for _, name := range kubepodsNames {
		path := filepath.Join(root, name)

		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat kubepods cgroup: %w", err)
		}
		if info.IsDir() {
			paths = append(paths, path)
		}
	}

	if len(paths) > 0 {
		return paths, nil
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || !slices.Contains(kubepodsNames, d.Name()) {
			return nil
		}

		paths = append(paths, path)
		return filepath.SkipDir
	})
	if err != nil {
		return nil, fmt.Errorf("find kubepods cgroup: %w", err)
	}

	if len(paths) == 0 {
		return nil, fmt.Errorf("%w in %q", ErrNoKubepods, root)
	}

	return paths, nil
}

func (c *PodCgroups) scan(kubepods string) error {
	return filepath.WalkDir(kubepods, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path != kubepods && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}

		if !d.IsDir() {
			return nil
		}

		podUID, isPod := podUIDFromPart(d.Name())
		if !isPod && path != kubepods {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			if path != kubepods && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}

		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("inode of %q is not available", path)
		}

		if path == kubepods {
			c.Kubepods = append(c.Kubepods, stat.Ino)
			return nil
		}

		c.Pods[podUID] = append(c.Pods[podUID], stat.Ino)
		if isPopulated(path) {
			c.Populated[podUID] = true
		}
		return filepath.SkipDir
	})
}

func isPopulated(cgroup string) bool {
	events, err := os.ReadFile(filepath.Join(cgroup, "cgroup.events"))
	return err == nil && strings.Contains(string(events), "populated 1")
}
