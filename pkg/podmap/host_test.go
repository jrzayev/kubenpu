package podmap

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

const containerID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestUnitFromCgroupPath(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{
			"/sys/fs/cgroup/system.slice/cups.service",
			"cups.service",
		},
		{
			"/sys/fs/cgroup/system.slice/systemd-udevd.service/udev",
			"systemd-udevd.service",
		},
		{
			"/user.slice/user@1000.service/app.slice/tunnel.service",
			"tunnel.service",
		},
		{
			"/user.slice/user@1000.service/app.slice/app-com.google.Chrome-3141.scope",
			"app-com.google.Chrome-3141.scope",
		},
		{
			"/sys/fs/cgroup",
			"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := unitFromCgroupPath(tt.path)
			if got != tt.want {
				t.Errorf("unitFromCgroupPath(%q) = %q, want %q",
					tt.path, got, tt.want)
			}
		})
	}
}

func TestUnitName(t *testing.T) {
	tests := []struct {
		unit string
		want string
	}{
		{"cups.service", "cups"},
		{"session-2.scope", "session-2"},
		{"app-com.google.Chrome-3141.scope", "com.google.Chrome"},
		{`app-gnome-terminator\x2drs-2890.scope`, "terminator-rs"},
		{"", ""},
		{"docker-" + containerID + ".scope", "docker-0123456789ab"},
		{"libpod-" + containerID + ".scope", "libpod-0123456789ab"},
		{"libpod-conmon-" + containerID + ".scope", "libpod-conmon-0123456789ab"},
		{"cri-containerd-" + containerID + ".scope", "cri-containerd-0123456789ab"},
		{"crio-" + containerID + ".scope", "crio-0123456789ab"},
		{containerID + ".scope", "0123456789ab"},
		{"docker-" + containerID + ".service", "docker-" + containerID},
		{"docker-" + containerID[1:] + ".scope", "docker-" + containerID[1:]},
		{"docker-" + containerID + "0.scope", "docker-" + containerID + "0"},
		{"docker-" + strings.ToUpper(containerID) + ".scope", "docker-" + strings.ToUpper(containerID)},
		{"docker-" + containerID + "-1.scope", "docker-" + containerID + "-1"},
		{"run-r" + containerID[:32] + ".scope", "run-r" + containerID[:32]},
		{"docker.service", "docker"},
	}

	for _, tt := range tests {
		t.Run(tt.unit, func(t *testing.T) {
			got := unitName(tt.unit)
			if got != tt.want {
				t.Errorf("unitName(%q) = %q, want %q",
					tt.unit, got, tt.want)
			}
		})
	}
}

func TestProcessName(t *testing.T) {
	procRoot := t.TempDir()

	err := os.MkdirAll(filepath.Join(procRoot, "42"), 0755)
	if err != nil {
		t.Fatal(err)
	}

	err = os.WriteFile(
		filepath.Join(procRoot, "42", "comm"),
		[]byte("python3\n"),
		0644,
	)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		tgid uint32
		want string
	}{
		{42, "python3"},
		{43, "unknown"},
	}

	for _, tt := range tests {
		t.Run(strconv.FormatUint(uint64(tt.tgid), 10), func(t *testing.T) {
			got := processName(procRoot, tt.tgid)
			if got != tt.want {
				t.Errorf("processName(%d) = %q, want %q",
					tt.tgid, got, tt.want)
			}
		})
	}
}

func inodeOf(t *testing.T, path string) uint64 {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("cannot get inode for %s", path)
	}

	return stat.Ino
}

func TestHostMapContainerInfo(t *testing.T) {
	cgroupRoot := t.TempDir()
	procRoot := t.TempDir()

	cgroupPath := filepath.Join(
		cgroupRoot,
		"system.slice",
		"llm.service",
	)

	if err := os.MkdirAll(cgroupPath, 0755); err != nil {
		t.Fatal(err)
	}

	cgroupID := inodeOf(t, cgroupPath)

	if err := os.MkdirAll(filepath.Join(procRoot, "42"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(procRoot, "42", "comm"),
		[]byte("python3\n"),
		0644,
	); err != nil {
		t.Fatal(err)
	}

	h, err := NewHostMap(cgroupRoot, procRoot, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		id   uint64
		tgid uint32
		want ContainerInfo
	}{
		{
			name: "existing process",
			id:   cgroupID,
			tgid: 42,
			want: ContainerInfo{
				Namespace:     "_host",
				PodName:       "llm",
				ContainerName: "python3",
			},
		},
		{
			name: "finished process",
			id:   cgroupID,
			tgid: 43,
			want: ContainerInfo{
				Namespace:     "_host",
				PodName:       "llm",
				ContainerName: "unknown",
			},
		},
		{
			name: "no unit",
			id:   inodeOf(t, cgroupRoot),
			tgid: 42,
			want: ContainerInfo{
				Namespace:     "_host",
				PodName:       "unknown",
				ContainerName: "python3",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := h.ContainerInfo(tt.id, tt.tgid)
			if err != nil {
				t.Fatal(err)
			}

			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func setComm(t *testing.T, procRoot string, tgid uint32, name string) {
	t.Helper()

	dir := filepath.Join(procRoot, strconv.FormatUint(uint64(tgid), 10))
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(name+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
}

func newCachedHostMap(t *testing.T, procRoot string, units ...string) (*HostMap, []uint64) {
	t.Helper()

	cgroupRoot := t.TempDir()
	ids := make([]uint64, len(units))
	for i, unit := range units {
		path := filepath.Join(cgroupRoot, unit)
		if err := os.Mkdir(path, 0755); err != nil {
			t.Fatal(err)
		}
		ids[i] = inodeOf(t, path)
	}

	h, err := NewHostMap(cgroupRoot, procRoot, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	return h, ids
}

func TestHostMapCache(t *testing.T) {
	procRoot := t.TempDir()

	synctest.Test(t, func(t *testing.T) {
		h, ids := newCachedHostMap(t, procRoot, "first.service", "second.service")
		check := func(step string, cgroupID uint64, tgid uint32, unit, process string) {
			t.Helper()

			got, err := h.ContainerInfo(cgroupID, tgid)
			want := ContainerInfo{Namespace: "_host", PodName: unit, ContainerName: process}
			if err != nil || got != want {
				t.Errorf("%s: ContainerInfo() = %+v, %v, want %+v", step, got, err, want)
			}
		}

		check("name not readable yet", ids[0], 42, "first", "unknown")
		setComm(t, procRoot, 42, "sh")
		check("unknown is not cached", ids[0], 42, "first", "sh")

		setComm(t, procRoot, 42, "python3")
		time.Sleep(hostCacheTTL - time.Nanosecond)
		check("before the time limit", ids[0], 42, "first", "sh")
		check("same tgid in another cgroup", ids[1], 42, "second", "python3")
		time.Sleep(time.Nanosecond)
		check("after the time limit", ids[0], 42, "first", "python3")

		if err := os.RemoveAll(filepath.Join(procRoot, "42")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(hostCacheTTL)
		check("process ended", ids[0], 42, "first", "python3")
		check("unknown process", ids[0], 43, "first", "unknown")
	})
}

func TestHostMapCacheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &HostMap{}
		for tgid := range uint32(hostCacheLimit + 1) {
			h.store(processKey{cgroupID: 1, tgid: tgid}, ContainerInfo{}, 0)
			if len(h.cache) > hostCacheLimit {
				t.Fatalf("%d entries, want at most %d", len(h.cache), hostCacheLimit)
			}
		}

		last := processKey{cgroupID: 1, tgid: hostCacheLimit}
		if _, ok := h.cache[last]; !ok {
			t.Error("the newest entry is missing")
		}

		time.Sleep(hostCacheTTL)
		h.store(processKey{cgroupID: 2, tgid: 1}, ContainerInfo{}, 0)
		if len(h.cache) != 1 {
			t.Errorf("%d entries after the time limit, want 1", len(h.cache))
		}
	})
}

func TestHostMapCallerInfo(t *testing.T) {
	const (
		running = 42
		ended   = 43
		unnamed = 44
		unseen  = 45
	)

	procRoot := t.TempDir()
	setComm(t, procRoot, running, "python3")
	h, ids := newCachedHostMap(t, procRoot, "llm.service")
	known, removed, noUnit := ids[0], uint64(1<<60), uint64(1<<60+1)
	callers := map[processKey][2]string{
		{known, running}:   {"sh", "other.service"},
		{known, ended}:     {"curl", "other.service"},
		{known, unnamed}:   {"", "other.service"},
		{removed, running}: {"sh", "job.service"},
		{removed, ended}:   {"curl", "docker-" + containerID + ".scope"},
		{noUnit, ended}:    {"curl", ""},
	}
	h.callers = func(cgroupID uint64, tgid uint32) (string, string, bool) {
		caller, ok := callers[processKey{cgroupID, tgid}]
		return caller[0], caller[1], ok
	}

	tests := []struct {
		name     string
		cgroupID uint64
		tgid     uint32
		unit     string
		process  string
	}{
		{"running process", known, running, "llm", "python3"},
		{"ended process", known, ended, "llm", "curl"},
		{"ended process without a name", known, unnamed, "llm", "unknown"},
		{"ended process that is not in the map", known, unseen, "llm", "unknown"},
		{"running process, removed cgroup", removed, running, "job", "python3"},
		{"ended process, removed cgroup", removed, ended, "docker-0123456789ab", "curl"},
		{"ended process, removed cgroup without a unit", noUnit, ended, "unknown", "curl"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := h.ContainerInfo(tt.cgroupID, tt.tgid); (err != nil) != (tt.cgroupID != known) {
				t.Errorf("ContainerInfo() error = %v, want an error only for a removed cgroup", err)
			}

			got, err := h.CallerInfo(tt.cgroupID, tt.tgid, 1)
			want := ContainerInfo{Namespace: "_host", PodName: tt.unit, ContainerName: tt.process}
			if err != nil || got != want {
				t.Errorf("CallerInfo() = %+v, %v, want %+v", got, err, want)
			}
		})
	}

	if _, err := h.CallerInfo(removed, unseen, 1); !errors.Is(err, ErrNotIndexed) {
		t.Errorf("CallerInfo(not in the map) error = %v, want %v", err, ErrNotIndexed)
	}
}

func TestHostMapReusedProcessID(t *testing.T) {
	const tgid = 42

	procRoot := t.TempDir()

	synctest.Test(t, func(t *testing.T) {
		h, ids := newCachedHostMap(t, procRoot, "llm.service")
		caller := ""
		h.callers = func(uint64, uint32) (string, string, bool) { return caller, "llm.service", caller != "" }
		check := func(step string, commHash uint32, process string) {
			t.Helper()

			got, err := h.CallerInfo(ids[0], tgid, commHash)
			want := ContainerInfo{Namespace: "_host", PodName: "llm", ContainerName: process}
			if err != nil || got != want {
				t.Errorf("%s: CallerInfo() = %+v, %v, want %+v", step, got, err, want)
			}
		}

		setComm(t, procRoot, tgid, "first")
		check("running process", 1, "first")
		setComm(t, procRoot, tgid, "second")
		check("same name in the call", 1, "first")
		check("new name in the call", 2, "second")
		check("no name in the event", 0, "second")

		if err := os.RemoveAll(filepath.Join(procRoot, strconv.Itoa(tgid))); err != nil {
			t.Fatal(err)
		}
		check("new process that is not in the map", 3, "unknown")
		caller = "third"
		check("new process that has ended", 3, "third")
		caller = ""
		check("name from the map is cached", 3, "third")
		time.Sleep(hostCacheTTL)
		check("last known name", 3, "third")
		check("name of another process", 4, "unknown")
	})
}

func TestSameUnitFromPathAndCaller(t *testing.T) {
	scope := "docker-" + containerID + ".scope"

	tests := map[string]string{
		"/sys/fs/cgroup/system.slice/cups.service":                                                "cups",
		"/sys/fs/cgroup/system.slice/systemd-udevd.service/udev":                                  "systemd-udevd",
		"/sys/fs/cgroup/system.slice/" + scope:                                                    "docker-0123456789ab",
		"/sys/fs/cgroup/system.slice/" + scope + "/init/worker":                                   "docker-0123456789ab",
		"/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope":                               "session-2",
		"/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/init.scope":                  "init",
		"/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/tunnel.service":    "tunnel",
		"/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-7.scope": "gnome",
		"/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice":                   "user@1000",
		"/sys/fs/cgroup/docker/" + containerID:                                                    "unknown",
		"/sys/fs/cgroup":                                                                          "unknown",
	}

	for path, want := range tests {
		fromPath := hostContainerInfo(path, "python3")
		fromCaller := hostContainerInfo(unitFromCgroupPath(path), "python3")
		if fromPath.PodName != want || fromCaller != fromPath {
			t.Errorf("%s: unit from the path %q, from the caller %q, want %q", path, fromPath.PodName, fromCaller.PodName, want)
		}
	}
}

func TestLabelName(t *testing.T) {
	tests := map[string]string{
		"":                     "unknown",
		"python3":              "python3",
		"видео":                "видео",
		"видеокодировщик"[:15]: "видеоко?",
		"\xff\xfe":             "?",
	}

	for name, want := range tests {
		if got := labelName(name); got != want {
			t.Errorf("labelName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestHostMapCacheConcurrentUse(t *testing.T) {
	const processes = 50

	procRoot := t.TempDir()
	h, ids := newCachedHostMap(t, procRoot, "llm.service")
	for tgid := range uint32(processes) {
		setComm(t, procRoot, tgid, "python"+strconv.FormatUint(uint64(tgid), 10))
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range uint32(20 * processes) {
				tgid := i % processes
				got, err := h.ContainerInfo(ids[0], tgid)
				if want := "python" + strconv.FormatUint(uint64(tgid), 10); err != nil || got.ContainerName != want {
					t.Errorf("ContainerInfo(%d) = %+v, %v, want %s", tgid, got, err, want)
				}
			}
		})
	}
	wg.Wait()
}

func TestHostMapLateCgroup(t *testing.T) {
	cgroupRoot := t.TempDir()
	procRoot := t.TempDir()

	if err := os.MkdirAll(filepath.Join(procRoot, "42"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(procRoot, "42", "comm"),
		[]byte("python3\n"),
		0644,
	); err != nil {
		t.Fatal(err)
	}

	h, err := NewHostMap(cgroupRoot, procRoot, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	cgroupPath := filepath.Join(cgroupRoot, "system.slice", "late.service")

	if err = os.MkdirAll(cgroupPath, 0755); err != nil {
		t.Fatal(err)
	}

	cgroupID := inodeOf(t, cgroupPath)

	got, err := h.ContainerInfo(cgroupID, 42)
	if err != nil {
		t.Fatal(err)
	}

	want := ContainerInfo{
		Namespace:     "_host",
		PodName:       "late",
		ContainerName: "python3",
	}

	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}

	if rebuilds := h.CgroupIndexRebuilds(); rebuilds != 1 {
		t.Errorf("CgroupIndexRebuilds() = %d, want 1", rebuilds)
	}
}

func TestHostMapUnknownCgroup(t *testing.T) {
	cgroupRoot := t.TempDir()
	procRoot := t.TempDir()

	h, err := NewHostMap(cgroupRoot, procRoot, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = h.ContainerInfo(1<<60, 42)

	if !errors.Is(err, ErrNotIndexed) {
		t.Errorf("got error %v, want %v", err, ErrNotIndexed)
	}
}

func TestHostMapListContainers(t *testing.T) {
	procRoot := t.TempDir()
	cgroupRoot := t.TempDir()

	pid42 := filepath.Join(procRoot, "42")
	if err := os.MkdirAll(pid42, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(pid42, "cgroup"),
		[]byte("0::/system.slice/llm.service\n"),
		0644,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(pid42, "comm"),
		[]byte("python3\n"),
		0644,
	); err != nil {
		t.Fatal(err)
	}

	pid44 := filepath.Join(procRoot, "44")
	if err := os.MkdirAll(pid44, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(pid44, "cgroup"),
		[]byte("0::/system.slice/llm.service\n"),
		0644,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(pid44, "comm"),
		[]byte("python3\n"),
		0644,
	); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(procRoot, "43"), 0755); err != nil {
		t.Fatal(err)
	}

	sysPath := filepath.Join(procRoot, "sys")
	if err := os.MkdirAll(sysPath, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(sysPath, "cgroup"),
		[]byte("0::/system.slice/llm.service\n"),
		0644,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(sysPath, "comm"),
		[]byte("python3\n"),
		0644,
	); err != nil {
		t.Fatal(err)
	}

	h, err := NewHostMap(cgroupRoot, procRoot, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	got, err := h.ListContainers()
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 {
		t.Fatalf("got %d containers, want 1: %+v", len(got), got)
	}

	want := ContainerInfo{
		Namespace:     "_host",
		PodName:       "llm",
		ContainerName: "python3",
	}

	if _, ok := got[want]; !ok {
		t.Errorf("container %+v not found in result: %+v", want, got)
	}
}

func TestHostMapShortContainerID(t *testing.T) {
	cgroupRoot := t.TempDir()
	procRoot := t.TempDir()

	scope := filepath.Join("system.slice", "docker-"+containerID+".scope")
	nested := filepath.Join(scope, "worker")
	if err := os.MkdirAll(filepath.Join(cgroupRoot, nested), 0755); err != nil {
		t.Fatal(err)
	}

	process := filepath.Join(procRoot, "42")
	if err := os.MkdirAll(process, 0755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"comm": "ollama\n", "cgroup": "0::/" + nested + "\n"} {
		if err := os.WriteFile(filepath.Join(process, name), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}

	h, err := NewHostMap(cgroupRoot, procRoot, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	want := ContainerInfo{Namespace: "_host", PodName: "docker-0123456789ab", ContainerName: "ollama"}
	for _, path := range []string{scope, nested} {
		got, infoErr := h.ContainerInfo(inodeOf(t, filepath.Join(cgroupRoot, path)), 42)
		if infoErr != nil {
			t.Fatal(infoErr)
		}
		if got != want {
			t.Errorf("ContainerInfo(%s) = %+v, want %+v", path, got, want)
		}
	}

	containers, err := h.ListContainers()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := containers[want]; !ok || len(containers) != 1 {
		t.Errorf("ListContainers() = %+v, want only %+v", containers, want)
	}
}

func TestHostMapListContainersReadError(t *testing.T) {
	cgroupRoot := t.TempDir()
	procRoot := filepath.Join(t.TempDir(), "missing-proc")

	h, err := NewHostMap(cgroupRoot, procRoot, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	got, err := h.ListContainers()

	if err == nil {
		t.Fatal("expected error for missing procRoot")
	}

	if got != nil {
		t.Errorf("got containers %+v, want nil", got)
	}
}
