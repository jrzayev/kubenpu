package loader

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const (
	testCgroups = "/sys/fs/cgroup"
	testIoctl   = 0xC0104442
)

func newTestCallers(t *testing.T) *Callers {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("requires root to load eBPF programs")
	}

	callers, err := NewCallers()
	if err != nil {
		t.Fatalf("NewCallers() error = %v", err)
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
	if err = enable(spec, bpfVarTraceAll); err != nil {
		t.Fatalf("enable() error = %v", err)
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
	const container = "docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope"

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

	callers := newTestCallers(t)
	_, call := newCallRecorder(t, callers)
	keepProcessName(t)
	setProcessName(t, "llm")
	before := ownCgroup(t)

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := fmt.Sprintf("kubenpu-test-%d-%d", os.Getpid(), i)
			path := filepath.Join(root, tt.cgroup)
			if err := os.MkdirAll(filepath.Join(testCgroups, path), 0o755); err != nil {
				t.Fatalf("MkdirAll() error = %v", err)
			}
			var stat syscall.Stat_t
			if err := syscall.Stat(filepath.Join(testCgroups, path), &stat); err != nil {
				t.Fatalf("Stat() error = %v", err)
			}

			joinCgroup(t, path)
			onThreadWithOtherName(t, func() {
				if event := call(); event.CgroupID != stat.Ino || event.CommHash == 0 {
					t.Errorf("event = %+v, want cgroup %d and a hash of the name", event, stat.Ino)
				}
			})
			joinCgroup(t, before)
			for dir := path; dir != "."; dir = filepath.Dir(dir) {
				if err := os.Remove(filepath.Join(testCgroups, dir)); err != nil {
					t.Fatalf("Remove() error = %v", err)
				}
			}

			comm, unit, ok := callers.Lookup(stat.Ino, uint32(os.Getpid()))
			if !ok || comm != "llm" || unit != tt.unit {
				t.Errorf("Lookup() = %q, %q, %v, want llm, %q", comm, unit, ok, tt.unit)
			}
		})
	}
}

func TestCallerName(t *testing.T) {
	callers := newTestCallers(t)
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
	if got := l.bpfObjects.Callers.MaxEntries(); got != 1 {
		t.Errorf("the map has room for %d callers, want 1", got)
	}

	var key bpfCallerKey
	if err := l.bpfObjects.Callers.NextKey(nil, &key); err == nil {
		t.Errorf("the map has the caller %+v, want none", key)
	}
	if _, _, ok := callers.Lookup(event.CgroupID, event.TGID); ok {
		t.Error("Lookup() = true, want false")
	}
	if err := callers.Close(); err != nil {
		t.Errorf("Close() error = %v, want nil", err)
	}
}

func TestFullMapKeepsNewCallers(t *testing.T) {
	const (
		perCPU = 32
		newest = 16
	)

	callers := newTestCallers(t)
	cpus := ebpf.MustPossibleCPU()
	if got := int(callers.entries.MaxEntries()); got < callersPerCPU*cpus {
		t.Errorf("room for %d callers on %d CPUs, want at least %d", got, cpus, callersPerCPU*cpus)
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}
	spec.Maps[bpfMapCallers].MaxEntries = uint32(perCPU * cpus)
	entries, err := ebpf.NewMap(spec.Maps[bpfMapCallers])
	if err != nil {
		t.Fatalf("NewMap() error = %v", err)
	}
	defer entries.Close()
	full := &Callers{entries: entries}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var before unix.CPUSet
	if err = unix.SchedGetaffinity(0, &before); err != nil {
		t.Fatalf("SchedGetaffinity() error = %v", err)
	}
	defer unix.SchedSetaffinity(0, &before)

	tgid := uint32(0)
	for range 10 {
		for cpu := range cpus {
			var one unix.CPUSet
			one.Set(cpu)
			if !before.IsSet(cpu) || unix.SchedSetaffinity(0, &one) != nil {
				continue
			}

			for range perCPU {
				tgid++
				if err = entries.Put(&bpfCallerKey{CgroupId: 1, Tgid: tgid}, &bpfCaller{}); err != nil {
					t.Fatalf("Put() error = %v", err)
				}
			}
			for i := range uint32(newest) {
				if _, _, ok := full.Lookup(1, tgid-i); !ok {
					t.Fatalf("CPU %d: caller %d is missing after %d newer callers", cpu, tgid-i, i)
				}
			}
		}
	}
}
