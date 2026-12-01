package podmap

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const missingCgroup = uint64(1) << 62

func dirInode(t *testing.T, path string) uint64 {
	t.Helper()

	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		t.Fatalf("Stat(%s) error = %v", path, err)
	}

	return stat.Ino
}

func TestRebuildCgroupIndex(t *testing.T) {
	t.Run("cgroup created after build is found by one rebuild", func(t *testing.T) {
		root := t.TempDir()

		idx, err := BuildCgroupIndex(root, time.Hour)
		if err != nil {
			t.Fatalf("BuildCgroupIndex() error = %v", err)
		}

		created := filepath.Join(root, "kubepods.slice")
		if err = os.Mkdir(created, 0o755); err != nil {
			t.Fatalf("Mkdir() error = %v", err)
		}
		id := dirInode(t, created)

		if _, err = idx.Lookup(id); !errors.Is(err, ErrNotIndexed) {
			t.Fatalf("Lookup() before rebuild error = %v, want ErrNotIndexed", err)
		}

		rebuilt, err := idx.RebuildCgroupIndex(id)
		if err != nil || !rebuilt {
			t.Fatalf("RebuildCgroupIndex() = %v, %v, want true, nil", rebuilt, err)
		}

		path, err := idx.Lookup(id)
		if err != nil {
			t.Fatalf("Lookup() after rebuild error = %v", err)
		}

		if path != created {
			t.Errorf("Lookup() = %q, want %q", path, created)
		}
	})

	t.Run("missing cgroup is not rebuilt again within interval", func(t *testing.T) {
		idx, err := BuildCgroupIndex(t.TempDir(), time.Hour)
		if err != nil {
			t.Fatalf("BuildCgroupIndex() error = %v", err)
		}

		if rebuilt, err := idx.RebuildCgroupIndex(missingCgroup); err != nil || !rebuilt {
			t.Fatalf("first RebuildCgroupIndex() = %v, %v, want true, nil", rebuilt, err)
		}

		if rebuilt, err := idx.RebuildCgroupIndex(missingCgroup); err != nil || rebuilt {
			t.Fatalf("second RebuildCgroupIndex() = %v, %v, want false, nil", rebuilt, err)
		}

		if rebuilt, err := idx.RebuildCgroupIndex(missingCgroup + 1); err != nil || !rebuilt {
			t.Fatalf("RebuildCgroupIndex() for another cgroup = %v, %v, want true, nil", rebuilt, err)
		}
	})

	t.Run("missing cgroup is retried after interval", func(t *testing.T) {
		idx, err := BuildCgroupIndex(t.TempDir(), time.Millisecond)
		if err != nil {
			t.Fatalf("BuildCgroupIndex() error = %v", err)
		}

		if rebuilt, err := idx.RebuildCgroupIndex(missingCgroup); err != nil || !rebuilt {
			t.Fatalf("first RebuildCgroupIndex() = %v, %v, want true, nil", rebuilt, err)
		}

		time.Sleep(5 * time.Millisecond)

		if rebuilt, err := idx.RebuildCgroupIndex(missingCgroup); err != nil || !rebuilt {
			t.Fatalf("RebuildCgroupIndex() after interval = %v, %v, want true, nil", rebuilt, err)
		}
	})
}

func TestPruneCache(t *testing.T) {
	root := t.TempDir()

	idx, err := BuildCgroupIndex(root, time.Hour)
	if err != nil {
		t.Fatalf("BuildCgroupIndex() error = %v", err)
	}

	live := dirInode(t, root)
	p := &PodMap{
		index: idx,
		cache: map[uint64]cacheEntry{
			live:          {info: ContainerInfo{PodName: "live"}, storedAt: time.Now()},
			missingCgroup: {info: ContainerInfo{PodName: "gone"}, storedAt: time.Now()},
		},
	}

	p.pruneCache()

	if _, ok := p.cache[live]; !ok {
		t.Errorf("pruneCache() removed entry for an indexed cgroup")
	}

	if _, ok := p.cache[missingCgroup]; ok {
		t.Errorf("pruneCache() kept entry for a cgroup that is not indexed")
	}
}
