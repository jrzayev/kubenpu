package podmap

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

func TestFindPodCgroups(t *testing.T) {
	const uid = "0a1b2c3d-1111-2222-3333-444455556666"
	const systemdUID = "0a1b2c3d_1111_2222_3333_444455556666"

	tests := []struct {
		name     string
		kubepods string
		pod      string
	}{
		{"systemd guaranteed", "kubepods.slice", "kubepods-pod" + systemdUID + ".slice"},
		{"systemd burstable", "kubepods.slice", "kubepods-burstable.slice/kubepods-burstable-pod" + systemdUID + ".slice"},
		{"cgroupfs guaranteed", "kubepods", "pod" + uid},
		{"cgroupfs besteffort", "kubepods", "besteffort/pod" + uid},
		{"nested", "docker/abc/kubepods", "burstable/pod" + uid},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			kubepods := filepath.Join(root, tt.kubepods)
			pod := filepath.Join(kubepods, tt.pod)

			for _, dir := range []string{filepath.Join(pod, "cri-containerd-abc.scope"), filepath.Join(root, "system.slice")} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatalf("MkdirAll() error = %v", err)
				}
			}

			got, err := FindPodCgroups(root)
			if err != nil {
				t.Fatalf("FindPodCgroups() error = %v", err)
			}

			if want := []uint64{dirInode(t, kubepods)}; !slices.Equal(got.Kubepods, want) {
				t.Errorf("Kubepods = %v, want %v", got.Kubepods, want)
			}
			if want := []uint64{dirInode(t, pod)}; len(got.Pods) != 1 || !slices.Equal(got.Pods[uid], want) {
				t.Errorf("Pods = %v, want %s: %v", got.Pods, uid, want)
			}
		})
	}

	if _, err := FindPodCgroups(t.TempDir()); !errors.Is(err, ErrNoKubepods) {
		t.Errorf("FindPodCgroups(no kubepods) error = %v, want ErrNoKubepods", err)
	}
}

func TestFindPodCgroupsPopulated(t *testing.T) {
	root := t.TempDir()
	pod := filepath.Join(root, "kubepods", "poduid")
	if err := os.MkdirAll(pod, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	for _, events := range []string{"", "populated 0\nfrozen 0\n", "populated 1\nfrozen 0\n"} {
		if events != "" {
			if err := os.WriteFile(filepath.Join(pod, "cgroup.events"), []byte(events), 0o644); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
		}

		got, err := FindPodCgroups(root)
		if err != nil {
			t.Fatalf("FindPodCgroups() error = %v", err)
		}
		if want := strings.HasPrefix(events, "populated 1"); got.Populated["uid"] != want {
			t.Errorf("Populated with cgroup.events %q = %v, want %v", events, got.Populated["uid"], want)
		}
	}
}

func TestFindPodCgroupsUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every directory")
	}

	root := t.TempDir()
	burstable := filepath.Join(root, "kubepods", "burstable")
	if err := os.MkdirAll(filepath.Join(burstable, "poduid"), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	if err := os.Chmod(burstable, 0); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(burstable, 0o755)
	})

	if _, err := FindPodCgroups(root); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("FindPodCgroups() with an unreadable directory error = %v, want ErrPermission", err)
	}
}
