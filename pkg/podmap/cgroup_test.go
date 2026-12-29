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

const (
	missingCgroup = uint64(1) << 62

	uid        = "0a1b2c3d-1111-2222-3333-444455556666"
	systemdUID = "0a1b2c3d_1111_2222_3333_444455556666"
)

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

func makeDirs(t *testing.T, root string, paths ...string) {
	t.Helper()

	for _, path := range paths {
		if err := os.MkdirAll(filepath.Join(root, path), 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}
	}
}

func makeKubepods(t *testing.T, root, kubepods string) {
	t.Helper()

	name, isSlice := strings.CutSuffix(filepath.Base(kubepods), ".slice")
	for _, class := range []string{"burstable", "besteffort"} {
		if isSlice {
			class = name + "-" + class + ".slice"
		}
		makeDirs(t, root, filepath.Join(kubepods, class))
	}
}

func TestParseCgroupToIDs(t *testing.T) {
	const container = "4f2d6b8a0c1e"
	const scope = "/cri-containerd-" + container + ".scope"
	const slice = "pod" + systemdUID + ".slice"

	tests := []struct {
		name string
		path string
		want bool
	}{
		{"systemd guaranteed", "kubepods.slice/kubepods-" + slice + scope, true},
		{"systemd burstable", "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-" + slice + scope, true},
		{"systemd besteffort", "kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-" + slice + scope, true},
		{"systemd cri-o", "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-" + slice + "/crio-" + container + ".scope", true},
		{"systemd child of a container", "kubepods.slice/kubepods-" + slice + scope + "/init", true},
		{"cgroupfs guaranteed", "kubepods/pod" + uid + "/" + container, true},
		{"cgroupfs burstable", "kubepods/burstable/pod" + uid + "/" + container, true},
		{"cgroupfs besteffort", "kubepods/besteffort/pod" + uid + "/" + container, true},
		{"k3s in a container", "docker/0123abcd/kubepods/besteffort/pod" + uid + "/" + container, true},
		{"k3s in a container with systemd", "system.slice/docker-0123abcd.scope/kubepods.slice/kubepods-" + slice + scope, true},
		{"own root systemd guaranteed", "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-" + slice + scope, true},
		{"own root systemd burstable", "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-" + slice + scope, true},
		{"own root systemd besteffort", "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-" + slice + scope, true},
		{"own root systemd two levels", "a.slice/a-podman.slice/a-podman-kubepods.slice/a-podman-kubepods-" + slice + scope, true},
		{"own root systemd escaped", "my_root.slice/my_root-kubepods.slice/my_root-kubepods-" + slice + scope, true},
		{"own root cgroupfs", "kubelet/kubepods/burstable/pod" + uid + "/" + container, true},
		{"kubelet inside a pod", "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-" + slice + scope + "/kubepods/podinner/abc", true},

		{"pod without a container", "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-" + slice, false},
		{"no pod", "kubelet.slice/kubelet-kubepods.slice", false},
		{"service", "system.slice/my-kubepods.service", false},
		{"service with the prefix", "system.slice/kubepods-exporter.service", false},
		{"slice of a user", "user.slice/user-1000.slice/user@1000.service/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-" + slice + scope, false},
		{"slice in another slice", "other.slice/kubelet-kubepods.slice/kubelet-kubepods-" + slice + scope, false},
		{"slice without its parent", "kubelet-kubepods.slice/kubelet-kubepods-" + slice + scope, false},
		{"slice with a similar name", "kubelet.slice/kubelet-mykubepods.slice/kubelet-mykubepods-" + slice + scope, false},
		{"pod slice of another root", "kubelet.slice/kubelet-kubepods.slice/other-kubepods-" + slice + scope, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			makeDirs(t, root, tt.path)

			idx, err := BuildCgroupIndex(root, time.Hour)
			if err != nil {
				t.Fatalf("BuildCgroupIndex() error = %v", err)
			}

			got, err := idx.ParseCgroupToIDs(dirInode(t, filepath.Join(root, tt.path)))
			if !tt.want {
				if err == nil || errors.Is(err, ErrNotPod) {
					t.Errorf("ParseCgroupToIDs() = %+v, %v, want an error that names the cgroup", got, err)
				}
				return
			}
			if want := (ToIDs{PodUID: uid, ContainerID: container}); err != nil || *got != want {
				t.Errorf("ParseCgroupToIDs() = %+v, %v, want %+v", got, err, want)
			}
		})
	}
}

func TestParseCgroupToIDsNotPod(t *testing.T) {
	root := t.TempDir()
	paths := []string{"system.slice/containerd.service", "kubelet.slice/kubelet.service", "user.slice/user-1000.slice"}
	makeDirs(t, root, paths...)

	idx, err := BuildCgroupIndex(root, time.Hour)
	if err != nil {
		t.Fatalf("BuildCgroupIndex() error = %v", err)
	}

	for _, path := range paths {
		if got, err := idx.ParseCgroupToIDs(dirInode(t, filepath.Join(root, path))); !errors.Is(err, ErrNotPod) {
			t.Errorf("ParseCgroupToIDs(%s) = %+v, %v, want ErrNotPod", path, got, err)
		}
	}
}

func TestFindPodCgroups(t *testing.T) {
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
		{"nested systemd", "docker/abc/kubepods.slice", "kubepods-pod" + systemdUID + ".slice"},
		{"own root systemd guaranteed", "kubelet.slice/kubelet-kubepods.slice", "kubelet-kubepods-pod" + systemdUID + ".slice"},
		{"own root systemd besteffort", "kubelet.slice/kubelet-kubepods.slice",
			"kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod" + systemdUID + ".slice"},
		{"own root systemd two levels", "a.slice/a-podman.slice/a-podman-kubepods.slice",
			"a-podman-kubepods-burstable.slice/a-podman-kubepods-burstable-pod" + systemdUID + ".slice"},
		{"own root cgroupfs", "kubelet/kubepods", "burstable/pod" + uid},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			kubepods := filepath.Join(root, tt.kubepods)
			pod := filepath.Join(kubepods, tt.pod)

			makeKubepods(t, root, tt.kubepods)
			makeDirs(t, pod, "cri-containerd-abc.scope")
			makeDirs(t, root, "system.slice/my-kubepods.service")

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

func TestFindPodCgroupsForeign(t *testing.T) {
	const kubelet = "kubelet.slice/kubelet-kubepods.slice"

	root := t.TempDir()
	makeDirs(t, root, kubelet, "system.slice/my-kubepods.service")
	for _, foreign := range []string{
		"user.slice/user-1000.slice/user@1000.service/" + kubelet,
		"other.slice/kubelet-kubepods.slice",
		"kubelet-kubepods.slice",
		"kubelet.slice/kubelet-mykubepods.slice",
	} {
		makeKubepods(t, root, foreign)
	}

	if got, err := FindPodCgroups(root); !errors.Is(err, ErrNoKubepods) {
		t.Errorf("FindPodCgroups() without a cgroup of the kubelet = %+v, %v, want ErrNoKubepods", got, err)
	}

	for _, kubepods := range []string{"docker/abc/kubepods", kubelet, "kubepods.slice"} {
		makeKubepods(t, root, kubepods)

		got, err := FindPodCgroups(root)
		if err != nil {
			t.Fatalf("FindPodCgroups() with %s error = %v", kubepods, err)
		}
		if want := []uint64{dirInode(t, filepath.Join(root, kubepods))}; !slices.Equal(got.Kubepods, want) {
			t.Errorf("Kubepods with %s = %v, want %v", kubepods, got.Kubepods, want)
		}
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
