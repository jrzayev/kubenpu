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

const (
	kubepodsName = "kubepods"
	sliceSuffix  = ".slice"
)

var kubepodsNames = []string{kubepodsName + sliceSuffix, kubepodsName}
var qosClasses = []string{"burstable", "besteffort"}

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

func parseCgroupPath(root, path string) (*ToIDs, error) {
	if !strings.Contains(path, kubepodsName) {
		return nil, ErrNotPod
	}

	kubepods, parts := splitKubepods(root, path)
	for i, part := range parts {
		podUID, ok := podUIDFromPart(part, kubepods)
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

func splitKubepods(root, path string) (string, []string) {
	parts := relativeParts(root, path)
	if i := kubepodsSliceIndex(parts); i >= 0 {
		return strings.TrimSuffix(parts[i], sliceSuffix), parts[i:]
	}

	parts = strings.Split(filepath.ToSlash(path), "/")
	for i, part := range parts {
		if strings.HasPrefix(part, kubepodsName) {
			return kubepodsName, parts[i:]
		}
	}

	return kubepodsName, nil
}

func relativeParts(root, path string) []string {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return nil
	}

	return strings.Split(filepath.ToSlash(relative), "/")
}

func kubepodsSliceIndex(parts []string) int {
	parent := ""
	for i, part := range parts {
		name, isSlice := strings.CutSuffix(part, sliceSuffix)
		component, isChild := strings.CutPrefix(name, parent)
		if !isSlice || !isChild || component == "" || strings.Contains(component, "-") {
			return -1
		}

		if component == kubepodsName {
			return i
		}
		parent = name + "-"
	}

	return -1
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

	return parseCgroupPath(idx.root, path)
}

func podUIDFromPart(part, kubepods string) (string, bool) {
	if name, ok := strings.CutPrefix(part, kubepods+"-"); ok && strings.HasSuffix(name, sliceSuffix) {
		_, uid, ok := strings.Cut("-"+strings.TrimSuffix(name, sliceSuffix), "-pod")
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

	var nested []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}

		switch {
		case isKubeletSlice(root, path):
			paths = append(paths, path)
		case slices.Contains(kubepodsNames, d.Name()):
			nested = append(nested, path)
		default:
			return nil
		}
		return filepath.SkipDir
	})
	if err != nil {
		return nil, fmt.Errorf("find kubepods cgroup: %w", err)
	}

	if len(paths) == 0 {
		paths = nested
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w in %q", ErrNoKubepods, root)
	}

	return paths, nil
}

func isKubeletSlice(root, path string) bool {
	parts := relativeParts(root, path)
	if len(parts) == 0 || kubepodsSliceIndex(parts) != len(parts)-1 {
		return false
	}

	name := strings.TrimSuffix(filepath.Base(path), sliceSuffix)
	for _, class := range qosClasses {
		info, err := os.Stat(filepath.Join(path, name+"-"+class+sliceSuffix))
		if err != nil || !info.IsDir() {
			return false
		}
	}

	return true
}

func (c *PodCgroups) scan(kubepods string) error {
	name := strings.TrimSuffix(filepath.Base(kubepods), sliceSuffix)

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

		podUID, isPod := podUIDFromPart(d.Name(), name)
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
