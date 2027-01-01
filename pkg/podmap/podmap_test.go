package podmap

import (
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

var podContainer = ContainerInfo{Namespace: "default", PodName: "llm", ContainerName: "app"}

func newTestPodMap(t *testing.T, root string, kept map[uint64]string) (*PodMap, *fakeRuntime, map[uint64]int) {
	t.Helper()

	fake := &fakeRuntime{containers: []*runtime.Container{{
		Id: containerID,
		Labels: map[string]string{
			podNamespaceLabel:  podContainer.Namespace,
			podNameLabel:       podContainer.PodName,
			containerNameLabel: podContainer.ContainerName,
		},
	}}}
	asked := make(map[uint64]int)

	p, err := NewPodMap(root, serveFakeRuntime(t, fake), time.Hour, 5*time.Second, time.Hour, func(cgroupID uint64) (string, bool) {
		asked[cgroupID]++
		path, ok := kept[cgroupID]
		return path, ok
	})
	if err != nil {
		t.Fatalf("NewPodMap() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	return p, fake, asked
}

func TestPodMapEndedContainer(t *testing.T) {
	const (
		slice = "pod" + systemdUID + ".slice"
		scope = "/cri-containerd-" + containerID + ".scope"
	)

	tests := []struct {
		name string
		path string
		want error
	}{
		{"systemd", "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-" + slice + scope, nil},
		{"systemd cri-o", "kubepods.slice/kubepods-" + slice + "/crio-" + containerID + ".scope", nil},
		{"systemd cri-o with crun", "kubepods.slice/kubepods-" + slice + "/crio-" + containerID + ".scope/container", nil},
		{"cgroupfs", "kubepods/besteffort/pod" + uid + "/" + containerID, nil},
		{"cgroupfs cri-o", "kubepods/pod" + uid + "/crio-" + containerID, nil},
		{"child of a container", "kubepods.slice/kubepods-" + slice + scope + "/system.slice/job.service", nil},
		{"kubelet with an own slice", "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-" + slice + scope, nil},
		{"kubelet inside a container", "docker/0123abcd/kubepods/pod" + uid + "/" + containerID, nil},
		{"service of the host", "system.slice/llm.service", ErrNotPod},
		{"session of the host", "user.slice/user-1000.slice/session-2.scope", ErrNotPod},
		{"container that the runtime does not know", "kubepods/pod" + uid + "/0123", ErrContainerNotFound},
	}

	kept := make(map[uint64]string)
	for i, tt := range tests {
		kept[missingCgroup+uint64(i)] = tt.path
	}
	p, _, _ := newTestPodMap(t, t.TempDir(), kept)

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := p.ContainerInfo(missingCgroup + uint64(i))
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Errorf("ContainerInfo() = %+v, %v, want %v", got, err, tt.want)
				}
				return
			}
			if err != nil || got != podContainer {
				t.Errorf("ContainerInfo() = %+v, %v, want %+v", got, err, podContainer)
			}
		})
	}

	if got := p.CgroupIndexRebuilds(); got != 0 {
		t.Errorf("the cgroup tree was read %d times, want 0", got)
	}
}

func TestPodMapLookupOrder(t *testing.T) {
	const (
		ended   = missingCgroup
		service = missingCgroup + 1
		unknown = missingCgroup + 2
	)

	root := t.TempDir()
	path := filepath.Join("kubepods", "pod"+uid, containerID)
	makeDirs(t, root, filepath.Join(path, "before"))
	p, _, asked := newTestPodMap(t, root, map[uint64]string{ended: path, service: "system.slice/llm.service"})
	makeDirs(t, root, filepath.Join(path, "after"))
	before, after := dirInode(t, filepath.Join(root, path, "before")), dirInode(t, filepath.Join(root, path, "after"))

	tests := []struct {
		name     string
		cgroupID uint64
		want     error
		asked    int
		rebuilds uint64
	}{
		{"in the index", before, nil, 0, 0},
		{"kept path", ended, nil, 1, 0},
		{"kept path of a host program", service, ErrNotPod, 1, 0},
		{"path not kept", after, nil, 1, 1},
		{"path not kept and cgroup removed", unknown, ErrNotIndexed, 2, 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 2 {
				if got, err := p.ContainerInfo(tt.cgroupID); !errors.Is(err, tt.want) || (err == nil && got != podContainer) {
					t.Errorf("ContainerInfo() = %+v, %v, want %+v, %v", got, err, podContainer, tt.want)
				}
			}
			if asked[tt.cgroupID] != tt.asked || p.CgroupIndexRebuilds() != tt.rebuilds {
				t.Errorf("asked for the kept path %d times, read the cgroup tree %d times, want %d and %d",
					asked[tt.cgroupID], p.CgroupIndexRebuilds(), tt.asked, tt.rebuilds)
			}
		})
	}
}

func TestPodMapAsksRuntimeAgain(t *testing.T) {
	p, fake, _ := newTestPodMap(t, t.TempDir(), map[uint64]string{missingCgroup: "kubepods/pod" + uid + "/" + containerID})

	containers := fake.containers
	fake.containers = nil
	if _, err := p.ContainerInfo(missingCgroup); !errors.Is(err, ErrContainerNotFound) {
		t.Errorf("ContainerInfo() error = %v, want %v", err, ErrContainerNotFound)
	}

	fake.containers = containers
	if got, err := p.ContainerInfo(missingCgroup); err != nil || got != podContainer {
		t.Errorf("ContainerInfo() = %+v, %v, want %+v", got, err, podContainer)
	}
}

func TestPodMapCacheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &PodMap{cacheTTL: time.Minute}
		for id := range uint64(podCacheLimit + 1) {
			p.store(id, ContainerInfo{}, nil)
			if len(p.cache) > podCacheLimit {
				t.Fatalf("%d entries, want at most %d", len(p.cache), podCacheLimit)
			}
		}
		if _, ok := p.cache[podCacheLimit]; !ok {
			t.Error("the newest entry is missing")
		}

		time.Sleep(time.Minute - time.Nanosecond)
		p.store(1, podContainer, nil)
		time.Sleep(time.Nanosecond)
		p.store(2, ContainerInfo{}, ErrNotPod)
		if len(p.cache) != 2 || p.cache[1].info != podContainer || !errors.Is(p.cache[2].err, ErrNotPod) {
			t.Errorf("entries after the time limit = %+v, want only the two new ones", p.cache)
		}
	})
}
