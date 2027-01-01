package loader

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const (
	testCgroups   = "/sys/fs/cgroup"
	testContainer = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testIoctl     = 0xC0104442
)

func newTestCallers(t *testing.T, create func() (*Callers, error)) *Callers {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	callers, err := create()
	if err != nil {
		t.Fatalf("create() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := callers.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	return callers
}

func newCallRecorder(t *testing.T, callers *Callers) (*Loader, func() Event) {
	t.Helper()

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}
	spec.Programs[bpfProgKubenpuIoctl].AttachTo = "random_ioctl"
	spec.Programs[bpfProgKubenpuIoctlExit].AttachTo = "random_ioctl"
	if err = setVariable(spec, bpfVarTraceAll, uint8(1)); err != nil {
		t.Fatalf("setVariable() error = %v", err)
	}
	opts, err := callers.LoadOptions(spec, false)
	if err != nil {
		t.Fatalf("LoadOptions() error = %v", err)
	}

	l := &Loader{}
	if err = spec.LoadAndAssign(&l.bpfObjects, opts); err != nil {
		t.Fatalf("LoadAndAssign() error = %v", err)
	}
	t.Cleanup(func() {
		if cerr := l.Close(); cerr != nil {
			t.Errorf("Close() error = %v", cerr)
		}
	})

	file, err := os.Open("/dev/urandom")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = file.Close() })

	if err = l.AddDevice(1, 9, 1); err != nil {
		t.Fatalf("AddDevice() error = %v", err)
	}
	if err = l.Attach(); err != nil {
		t.Fatalf("Attach() error = %v", err)
	}
	if err = l.CreateReader(); err != nil {
		t.Fatalf("CreateReader() error = %v", err)
	}

	cmd := uint32(testIoctl)

	return l, func() Event {
		cmd++
		recorded := make(chan Event, 1)
		go func() {
			defer close(recorded)

			for {
				event, rerr := l.ReadEvent()
				if rerr != nil {
					t.Errorf("ReadEvent() error = %v", rerr)
					return
				}
				if event.TGID == uint32(os.Getpid()) && event.Cmd == cmd {
					recorded <- event
					return
				}
			}
		}()

		for {
			unix.Syscall(unix.SYS_IOCTL, file.Fd(), uintptr(cmd), 0)
			select {
			case event := <-recorded:
				return event
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
}

func joinCgroup(t *testing.T, path string) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(testCgroups, path, "cgroup.procs"), []byte("0"), 0); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func ownCgroup(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	_, path, ok := strings.Cut(strings.TrimSpace(string(data)), "0::")
	if !ok {
		t.Fatalf("no cgroup v2 in %q", data)
	}

	return path
}

func makeCgroup(t *testing.T, path string) uint64 {
	t.Helper()

	if err := os.MkdirAll(filepath.Join(testCgroups, path), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(filepath.Join(testCgroups, path), &stat); err != nil {
		t.Fatalf("Stat() error = %v", err)
	}

	return stat.Ino
}

func removeCgroups(t *testing.T, path, parent string) {
	t.Helper()

	for ; path != parent; path = filepath.Dir(path) {
		if err := os.Remove(filepath.Join(testCgroups, path)); err != nil {
			t.Fatalf("Remove() error = %v", err)
		}
	}
}

func existingParent(t *testing.T, path string) string {
	t.Helper()

	for ; path != "."; path = filepath.Dir(path) {
		if _, err := os.Stat(filepath.Join(testCgroups, path)); err == nil {
			return path
		}
	}

	return path
}

func callFromCgroup(t *testing.T, call func() Event, path string) Event {
	t.Helper()

	before, parent := ownCgroup(t), existingParent(t, path)
	id := makeCgroup(t, path)
	joinCgroup(t, path)
	event := call()
	joinCgroup(t, before)
	removeCgroups(t, path, parent)

	if event.CgroupID != id {
		t.Errorf("call from cgroup %d, want %d", event.CgroupID, id)
	}

	return event
}

func setProcessName(t *testing.T, name string) {
	t.Helper()

	if err := os.WriteFile("/proc/self/comm", []byte(name), 0); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func keepProcessName(t *testing.T) {
	t.Helper()

	name, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	t.Cleanup(func() { setProcessName(t, string(name)) })
}

func onThreadWithOtherName(t *testing.T, run func()) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()

		if unix.Gettid() == unix.Getpid() {
			onThreadWithOtherName(t, run)
			return
		}
		if err := os.WriteFile(fmt.Sprintf("/proc/self/task/%d/comm", unix.Gettid()), []byte("worker"), 0); err != nil {
			t.Errorf("WriteFile() error = %v", err)
			return
		}
		run()
	}()
	<-done
}

func TestCallerUnit(t *testing.T) {
	const container = "docker-" + testContainer + ".scope"

	longName := strings.Repeat("a", unix.NAME_MAX-len(".service")) + ".service"
	tests := []struct {
		name   string
		cgroup string
		unit   string
	}{
		{"service", "system.slice/llm.service", "llm.service"},
		{"cgroup inside a service", "system.slice/llm.service/worker", "llm.service"},
		{"docker", "system.slice/" + container, container},
		{"cgroup inside a docker container", "system.slice/" + container + "/init/worker", container},
		{"session", "user.slice/user-1000.slice/session-2.scope", "session-2.scope"},
		{"user service", "user.slice/user-1000.slice/user@1000.service/app.slice/llm.service", "llm.service"},
		{"slice of a user manager", "user.slice/user-1000.slice/user@1000.service/app.slice", "user@1000.service"},
		{"names that are not units", "llm.service/a.services/b.scope.d/.scop", "llm.service"},
		{"longest name", longName, longName},
		{"deep cgroup", "llm.service" + strings.Repeat("/a", 31), "llm.service"},
		{"no unit", "docker/0123456789ab", ""},
	}

	callers := newTestCallers(t, NewCallers)
	_, call := newCallRecorder(t, callers)
	keepProcessName(t)
	setProcessName(t, "llm")

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(fmt.Sprintf("kubenpu-test-%d-%d", os.Getpid(), i), tt.cgroup)
			event := callFromCgroup(t, func() (event Event) {
				onThreadWithOtherName(t, func() { event = call() })
				return event
			}, path)
			if event.CommHash == 0 {
				t.Error("CommHash = 0, want a hash of the name")
			}

			comm, unit, ok := callers.Lookup(event.CgroupID, uint32(os.Getpid()))
			if !ok || comm != "llm" || unit != tt.unit {
				t.Errorf("Lookup() = %q, %q, %v, want llm, %q", comm, unit, ok, tt.unit)
			}
		})
	}
}

func TestCallerName(t *testing.T) {
	callers := newTestCallers(t, NewCallers)
	_, call := newCallRecorder(t, callers)
	keepProcessName(t)

	hashes := make(map[string]uint32)
	for _, name := range []string{"first", "second", "second-longer-15", "", "first"} {
		setProcessName(t, name)
		name = name[:min(len(name), 15)]
		event := call()

		comm, _, ok := callers.Lookup(event.CgroupID, event.TGID)
		if !ok || comm != name {
			t.Errorf("Lookup() = %q, %v, want %q", comm, ok, name)
		}
		if hash, seen := hashes[name]; seen && hash != event.CommHash {
			t.Errorf("hash of %q = %#x, want %#x as before", name, event.CommHash, hash)
		}
		for other, hash := range hashes {
			if other != name && hash == event.CommHash {
				t.Errorf("%q and %q have the same hash %#x", name, other, hash)
			}
		}
		hashes[name] = event.CommHash
	}

	if _, _, ok := callers.Lookup(1, 1); ok {
		t.Error("Lookup(unknown process) = true, want false")
	}
}

func TestCgroupPath(t *testing.T) {
	const (
		podSlice = "kubepods-burstable-pod0a1b2c3d_1111_2222_3333_444455556666.slice/"
		slices   = "kubepods.slice/kubepods-burstable.slice/"
		scope    = slices + podSlice + "cri-containerd-" + testContainer + ".scope"
	)

	long := strings.Repeat("a", 254)
	tests := []struct {
		name   string
		cgroup string
		kept   bool
	}{
		{"systemd", scope, true},
		{"systemd cri-o with crun", slices + podSlice + "crio-" + testContainer + ".scope/container", true},
		{"cgroupfs", "kubepods/burstable/pod0a1b2c3d-1111-2222-3333-444455556666/" + testContainer, true},
		{"kubelet with an own slice", "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-" +
			podSlice + "cri-containerd-" + testContainer + ".scope", true},
		{"docker in a container", scope + "/system.slice/docker-" + testContainer + ".scope", true},
		{"service", "system.slice/llm.service", true},
		{"longest path", strings.Join([]string{long, long, long, "a"}, "/"), true},
		{"deepest cgroup", scope + strings.Repeat("/a", 27), true},

		{"path too long", strings.Join([]string{long, long, long, "aa"}, "/"), false},
		{"name too long", "a/" + long + "a", false},
		{"name longer than a file name", "a/" + strings.Repeat("a", 1000), false},
		{"cgroup too deep", scope + strings.Repeat("/a", 28), false},
		{"root of the agent", "", false},
		{"outside the root of the agent", "../llm.service", false},
	}

	root := fmt.Sprintf("kubenpu-test-%d/docker", os.Getpid())
	callers := newTestCallers(t, func() (*Callers, error) {
		makeCgroup(t, root)
		return NewCgroupPaths(filepath.Join(testCgroups, root))
	})
	t.Cleanup(func() { removeCgroups(t, root, ".") })
	_, call := newCallRecorder(t, callers)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cgroup := filepath.Join(root, tt.cgroup)
			event := callFromCgroup(t, call, cgroup)
			if event.CommHash != 0 {
				t.Errorf("CommHash = %#x, want 0", event.CommHash)
			}

			want := ""
			if tt.kept {
				want = tt.cgroup
			}
			if got, ok := callers.CgroupPath(event.CgroupID); got != want || ok != tt.kept {
				t.Errorf("CgroupPath() = %q, %v, want %q, %v", got, ok, want, tt.kept)
			}
		})
	}
}

func TestCgroupPathFromHostRoot(t *testing.T) {
	callers := newTestCallers(t, func() (*Callers, error) { return NewCgroupPaths(testCgroups) })
	_, call := newCallRecorder(t, callers)

	cgroup := fmt.Sprintf("kubenpu-test-%d.slice/docker-%s.scope/init.scope", os.Getpid(), testContainer)
	for _, want := range []string{cgroup, strings.TrimPrefix(ownCgroup(t), "/")} {
		event := call()
		if want == cgroup {
			event = callFromCgroup(t, call, cgroup)
		}
		if got, ok := callers.CgroupPath(event.CgroupID); !ok || got != want {
			t.Errorf("CgroupPath() = %q, %v, want %q", got, ok, want)
		}
	}
}

func TestWithoutCallers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	var callers *Callers
	l, call := newCallRecorder(t, callers)

	event := call()
	if event.CommHash != 0 {
		t.Errorf("CommHash = %#x, want 0", event.CommHash)
	}
	for _, entries := range []*ebpf.Map{l.bpfObjects.Callers, l.bpfObjects.CgroupPaths} {
		if got := entries.MaxEntries(); got != 1 {
			t.Errorf("%s has room for %d entries, want 1", entries, got)
		}

		key := make([]byte, entries.KeySize())
		if err := entries.NextKey(nil, key); err == nil {
			t.Errorf("%s has the key %v, want none", entries, key)
		}
	}
	if _, ok := callers.CgroupPath(event.CgroupID); ok {
		t.Error("CgroupPath() = true, want false")
	}
	if _, _, ok := callers.Lookup(event.CgroupID, event.TGID); ok {
		t.Error("Lookup() = true, want false")
	}
	if err := callers.Close(); err != nil {
		t.Errorf("Close() error = %v, want nil", err)
	}
}

func TestFullMapKeepsNewEntries(t *testing.T) {
	tests := []struct {
		name   string
		create func() (*Callers, error)
		perCPU int
	}{
		{bpfMapCallers, NewCallers, callersPerCPU},
		{bpfMapCgroupPaths, func() (*Callers, error) { return NewCgroupPaths(testCgroups) }, cgroupPathsPerCPU},
	}

	cpus := ebpf.MustPossibleCPU()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := int(newTestCallers(t, tt.create).entries.MaxEntries()); got < tt.perCPU*cpus {
				t.Errorf("room for %d entries on %d CPUs, want at least %d", got, cpus, tt.perCPU*cpus)
			}

			spec, err := loadBpf()
			if err != nil {
				t.Fatalf("loadBpf() error = %v", err)
			}
			spec.Maps[tt.name].MaxEntries = uint32(tt.perCPU * cpus)
			entries, err := ebpf.NewMap(spec.Maps[tt.name])
			if err != nil {
				t.Fatalf("NewMap() error = %v", err)
			}
			defer entries.Close()

			fillOnEveryCPU(t, entries, tt.perCPU)
		})
	}
}

func fillOnEveryCPU(t *testing.T, entries *ebpf.Map, perCPU int) {
	t.Helper()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var before unix.CPUSet
	if err := unix.SchedGetaffinity(0, &before); err != nil {
		t.Fatalf("SchedGetaffinity() error = %v", err)
	}
	defer unix.SchedSetaffinity(0, &before)

	id := uint64(0)
	key, value := make([]byte, entries.KeySize()), make([]byte, entries.ValueSize())
	for range 10 {
		for cpu := range ebpf.MustPossibleCPU() {
			var one unix.CPUSet
			one.Set(cpu)
			if !before.IsSet(cpu) || unix.SchedSetaffinity(0, &one) != nil {
				continue
			}

			for range perCPU {
				id++
				binary.NativeEndian.PutUint64(key, id)
				if err := entries.Put(key, value); err != nil {
					t.Fatalf("Put() error = %v", err)
				}
			}
			for i := range uint64(perCPU / 2) {
				binary.NativeEndian.PutUint64(key, id-i)
				if err := entries.Lookup(key, value); err != nil {
					t.Fatalf("CPU %d: entry %d is missing after %d newer entries: %v", cpu, id-i, i, err)
				}
			}
		}
	}
}
