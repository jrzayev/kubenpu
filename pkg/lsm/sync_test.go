package lsm

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jrzayev/kubenpu/pkg/podmap"
)

type fakeStore struct {
	kubepods map[uint64]bool
	pods     map[uint64]bool
	writes   int
	err      error
	onSetPod func(id uint64)
}

func newFakeStore() *fakeStore {
	return &fakeStore{kubepods: make(map[uint64]bool), pods: make(map[uint64]bool)}
}

func (f *fakeStore) SetKubepods(id uint64) error {
	f.kubepods[id] = true
	return f.err
}

func (f *fakeStore) DeleteKubepods(id uint64) error {
	delete(f.kubepods, id)
	return f.err
}

func (f *fakeStore) SetPod(id uint64, allowed bool) error {
	f.writes++
	f.pods[id] = allowed
	if f.onSetPod != nil {
		f.onSetPod(id)
	}
	return f.err
}

func (f *fakeStore) DeletePod(id uint64) error {
	delete(f.pods, id)
	return f.err
}

type fakeCRI struct {
	mu        sync.Mutex
	sandboxes []podmap.Sandbox
	lists     int
	watches   int
	listErr   error
	watch     func(ctx context.Context, attempt int, notify func()) error
}

func (f *fakeCRI) ListSandboxes(context.Context) ([]podmap.Sandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.lists++
	return f.sandboxes, f.listErr
}

func (f *fakeCRI) WatchContainerEvents(ctx context.Context, notify func()) error {
	f.mu.Lock()
	f.watches++
	attempt := f.watches
	f.mu.Unlock()

	return f.watch(ctx, attempt, notify)
}

func (f *fakeCRI) listCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.lists
}

func makeCgroup(t *testing.T, root, path string) uint64 {
	t.Helper()

	dir := filepath.Join(root, path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	setPopulated(t, root, path, "1")

	var stat syscall.Stat_t
	if err := syscall.Stat(dir, &stat); err != nil {
		t.Fatalf("Stat() error = %v", err)
	}

	return stat.Ino
}

func setPopulated(t *testing.T, root, path, populated string) {
	t.Helper()

	events := filepath.Join(root, path, "cgroup.events")
	if err := os.WriteFile(events, []byte("populated "+populated+"\nfrozen 0\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func allowPolicy(t *testing.T) Policy {
	t.Helper()

	p, err := NewPolicy(ModeEnforce, []string{"good"}, nil)
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}

	return p
}

func TestSync(t *testing.T) {
	root := t.TempDir()
	kubepods := makeCgroup(t, root, "kubepods")
	good := makeCgroup(t, root, "kubepods/burstable/poduid-good")
	bad := makeCgroup(t, root, "kubepods/poduid-bad")
	makeCgroup(t, root, "kubepods/poduid-not-in-cri")

	cri := &fakeCRI{sandboxes: []podmap.Sandbox{
		{Namespace: "good", Name: "a", UID: "uid-good", Ready: true},
		{Namespace: "bad", Name: "b", UID: "uid-bad", Ready: true},
		{Namespace: "bad", Name: "finished", UID: "uid-finished"},
	}}
	store := newFakeStore()
	s := NewSyncer(allowPolicy(t), cri, store, root)

	for range 2 {
		if err := s.Sync(context.Background()); err != nil {
			t.Fatalf("Sync() error = %v", err)
		}
	}

	if want := map[uint64]bool{good: true, bad: false}; !maps.Equal(store.pods, want) {
		t.Errorf("pods = %v, want %v", store.pods, want)
	}
	if want := map[uint64]bool{kubepods: true}; !maps.Equal(store.kubepods, want) {
		t.Errorf("kubepods = %v, want %v", store.kubepods, want)
	}
	if store.writes != 2 {
		t.Errorf("pod writes = %d, want 2", store.writes)
	}

	cri.listErr = errors.New("cri down")
	if err := s.Sync(context.Background()); err == nil {
		t.Error("Sync() with a failing CRI error = nil, want error")
	}
	if len(store.pods) != 2 {
		t.Errorf("pods after a CRI error = %v, want both kept", store.pods)
	}

	cri.listErr = nil
	cri.sandboxes = append(cri.sandboxes[1:], podmap.Sandbox{Namespace: "bad", Name: "c", UID: "uid-lost", Ready: true})
	if err := s.Sync(context.Background()); !errors.Is(err, ErrPodCgroupNotFound) {
		t.Errorf("Sync() error = %v, want ErrPodCgroupNotFound", err)
	}
	if want := map[uint64]bool{bad: false}; !maps.Equal(store.pods, want) {
		t.Errorf("pods after removal = %v, want %v", store.pods, want)
	}
}

func TestSyncKubeletCgroupRoot(t *testing.T) {
	const slice = "kubelet.slice/kubelet-kubepods.slice"

	root := t.TempDir()
	kubepods := makeCgroup(t, root, slice)
	good := makeCgroup(t, root, slice+"/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-poduid_good.slice")
	bad := makeCgroup(t, root, slice+"/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-poduid_bad.slice")
	makeCgroup(t, root, "docker/abc/kubepods/poduid-good")
	makeCgroup(t, root, "user.slice/"+slice+"/kubelet-kubepods-poduid_good.slice")

	cri := &fakeCRI{sandboxes: []podmap.Sandbox{
		{Namespace: "good", Name: "a", UID: "uid-good", Ready: true},
		{Namespace: "bad", Name: "b", UID: "uid-bad", Ready: true},
	}}
	store := newFakeStore()

	if err := NewSyncer(allowPolicy(t), cri, store, root).Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	if want := map[uint64]bool{good: true, bad: false}; !maps.Equal(store.pods, want) {
		t.Errorf("pods = %v, want %v", store.pods, want)
	}
	if want := map[uint64]bool{kubepods: true}; !maps.Equal(store.kubepods, want) {
		t.Errorf("kubepods = %v, want %v", store.kubepods, want)
	}
}

func TestSyncErrors(t *testing.T) {
	cri := &fakeCRI{sandboxes: []podmap.Sandbox{{Namespace: "good", UID: "uid", Ready: true}}}

	err := NewSyncer(allowPolicy(t), cri, newFakeStore(), t.TempDir()).Sync(context.Background())
	if !errors.Is(err, podmap.ErrNoKubepods) {
		t.Errorf("Sync() without kubepods error = %v, want ErrNoKubepods", err)
	}

	root := t.TempDir()
	makeCgroup(t, root, "kubepods/poduid")

	store := newFakeStore()
	s := NewSyncer(allowPolicy(t), cri, store, root)

	store.err = errors.New("map is full")
	if err = s.Sync(context.Background()); !errors.Is(err, store.err) {
		t.Errorf("Sync() error = %v, want %v", err, store.err)
	}

	store.err = nil
	if err = s.Sync(context.Background()); err != nil {
		t.Errorf("Sync() retry error = %v, want nil", err)
	}
	if store.writes == 0 || len(s.pods) != 1 {
		t.Errorf("pods after retry = %v with %d writes, want 1 pod", s.pods, store.writes)
	}
}

func TestSyncNoPodMatched(t *testing.T) {
	root := t.TempDir()
	makeCgroup(t, root, "kubepods")

	cri := &fakeCRI{}
	store := newFakeStore()
	s := NewSyncer(allowPolicy(t), cri, store, root)

	if err := s.Sync(context.Background()); err != nil {
		t.Errorf("Sync() on a node without pods error = %v, want nil", err)
	}

	cri.sandboxes = []podmap.Sandbox{{Namespace: "good", Name: "a", UID: "uid", Ready: true}}
	if err := s.Sync(context.Background()); !errors.Is(err, ErrNoPodMatched) || errors.Is(err, ErrPodCgroupNotFound) {
		t.Errorf("Sync() without pod cgroups error = %v, want only ErrNoPodMatched", err)
	}

	makeCgroup(t, root, "kubepods/poduid")
	setPopulated(t, root, "kubepods/poduid", "0")
	if err := s.Sync(context.Background()); !errors.Is(err, ErrNoPodMatched) {
		t.Errorf("Sync() with processes outside the pod cgroup error = %v, want ErrNoPodMatched", err)
	}

	setPopulated(t, root, "kubepods/poduid", "1")
	if err := s.Sync(context.Background()); err != nil {
		t.Errorf("Sync() with a matching pod error = %v, want nil", err)
	}

	cri.sandboxes = nil
	if err := s.Sync(context.Background()); !errors.Is(err, ErrNoPodMatched) {
		t.Errorf("Sync() with pod cgroups and an empty CRI list error = %v, want ErrNoPodMatched", err)
	}
	if len(store.pods) != 1 {
		t.Errorf("pods after an empty CRI list = %v, want the old one kept", store.pods)
	}
}

func TestPodInfo(t *testing.T) {
	root := t.TempDir()
	stays := makeCgroup(t, root, "kubepods/poduid-stays")
	goes := makeCgroup(t, root, "kubepods/poduid-goes")

	cri := &fakeCRI{sandboxes: []podmap.Sandbox{
		{Namespace: "good", Name: "stays", UID: "uid-stays", Ready: true},
		{Namespace: "bad", Name: "goes", UID: "uid-goes", Ready: true},
	}}

	synctest.Test(t, func(t *testing.T) {
		store := newFakeStore()
		s := NewSyncer(allowPolicy(t), cri, store, root)
		store.onSetPod = func(id uint64) {
			if _, ok := s.PodInfo(id); !ok {
				t.Errorf("PodInfo(%d) is not known when its verdict is stored", id)
			}
		}

		check := func(when string, id uint64, want podmap.ContainerInfo) {
			t.Helper()

			if err := s.Sync(context.Background()); err != nil {
				t.Fatalf("Sync() %s error = %v", when, err)
			}
			if got, ok := s.PodInfo(id); got != want || ok != (want != podmap.ContainerInfo{}) {
				t.Errorf("PodInfo() %s = %+v, %t, want %+v", when, got, ok, want)
			}
		}

		gone := podmap.ContainerInfo{Namespace: "bad", PodName: "goes"}
		check("of a running pod", goes, gone)
		check("of an unknown pod", 0, podmap.ContainerInfo{})

		all := cri.sandboxes
		time.Sleep(time.Hour)
		cri.sandboxes = all[:1]
		check("right after the pod is gone", goes, gone)

		time.Sleep(podRetention - time.Second)
		check("before the retention ends", goes, gone)

		cri.sandboxes = all
		check("of a pod that is back", goes, gone)
		cri.sandboxes = all[:1]
		check("after it is gone again", goes, gone)

		time.Sleep(podRetention - time.Second)
		check("before the new retention ends", goes, gone)

		time.Sleep(time.Second)
		check("after the retention", goes, podmap.ContainerInfo{})
		check("of the pod that stays", stays, podmap.ContainerInfo{Namespace: "good", PodName: "stays"})
	})
}

func runSyncer(t *testing.T, cri *fakeCRI, check func(reported func() int)) {
	t.Helper()

	root := t.TempDir()
	makeCgroup(t, root, "kubepods")

	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		reports := 0

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})

		go func() {
			defer close(done)
			NewSyncer(allowPolicy(t), cri, newFakeStore(), root).Run(ctx, func(error) {
				mu.Lock()
				defer mu.Unlock()
				reports++
			})
		}()

		synctest.Wait()
		check(func() int {
			mu.Lock()
			defer mu.Unlock()
			return reports
		})

		cancel()
		<-done
	})
}

func advance(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestRunEvents(t *testing.T) {
	var trigger func()
	cri := &fakeCRI{watch: func(ctx context.Context, _ int, notify func()) error {
		trigger = notify
		<-ctx.Done()
		return ctx.Err()
	}}

	runSyncer(t, cri, func(reported func() int) {
		if got := cri.listCount(); got != 1 {
			t.Errorf("lists at start = %d, want 1", got)
		}

		trigger()
		synctest.Wait()
		if got := cri.listCount(); got != 2 {
			t.Errorf("lists after an event = %d, want 2", got)
		}

		advance(resyncInterval + time.Millisecond)
		if got := cri.listCount(); got != 3 {
			t.Errorf("lists after the resync interval = %d, want 3", got)
		}
		if got := reported(); got != 0 {
			t.Errorf("reported errors = %d, want 0", got)
		}
	})
}

func TestRunPollsWithoutEvents(t *testing.T) {
	cri := &fakeCRI{watch: func(context.Context, int, func()) error {
		return podmap.ErrEventsNotSupported
	}}

	runSyncer(t, cri, func(func() int) {
		before := cri.listCount()

		advance(3*pollInterval + time.Millisecond)
		if got := cri.listCount() - before; got != 3 {
			t.Errorf("lists in three poll intervals = %d, want 3", got)
		}
		if cri.watches != 1 {
			t.Errorf("watches = %d, want 1", cri.watches)
		}
	})
}

func TestRunReconnects(t *testing.T) {
	cri := &fakeCRI{watch: func(ctx context.Context, attempt int, _ func()) error {
		if attempt < 3 {
			return errors.New("stream broken")
		}
		<-ctx.Done()
		return ctx.Err()
	}}

	runSyncer(t, cri, func(reported func() int) {
		advance(2*reconnectDelay + time.Millisecond)

		if cri.watches != 3 {
			t.Errorf("watches = %d, want 3", cri.watches)
		}
		if got := cri.listCount(); got != 3 {
			t.Errorf("lists = %d, want one per connection", got)
		}
		if got := reported(); got != 2 {
			t.Errorf("reported errors = %d, want 2", got)
		}
	})
}
