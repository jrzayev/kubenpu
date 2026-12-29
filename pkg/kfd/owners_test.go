package kfd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fakeProcesses map[uint32]identity

func (f fakeProcesses) lookup(tgid uint32) (identity, bool, error) {
	process, ok := f[tgid]
	return process, ok, nil
}

func readOwners(t *testing.T, o *owners, nowNs uint64) map[uint32]Process {
	t.Helper()

	processes, err := o.read(nowNs)
	if err != nil {
		t.Fatalf("read() error = %v", err)
	}

	byID := make(map[uint32]Process, len(processes))
	for _, process := range processes {
		byID[process.TGID] = process
	}

	return byID
}

func assertOwner(t *testing.T, when string, process Process, cgroupID uint64, known bool) {
	t.Helper()

	if process.CgroupID != cgroupID || process.Known != known {
		t.Errorf("%s: cgroup = %d, known = %t, want %d, %t", when, process.CgroupID, process.Known, cgroupID, known)
	}
}

func replaceProcess(t *testing.T, path string, tgid uint32, files map[string]string) {
	t.Helper()

	next := addProcess(t, path, tgid+1000, files)
	dir := processPath(path, tgid)
	removeAll(t, dir)
	if err := os.Rename(next, dir); err != nil {
		t.Fatalf("Rename() error = %v", err)
	}
}

func TestOwners(t *testing.T) {
	path := t.TempDir()
	processes := fakeProcesses{100: {startNs: 10, cgroupID: 1}}
	o := newOwners(path, processes.lookup)

	if got := readOwners(t, o, 1); len(got) != 0 {
		t.Errorf("without the driver: read() = %v, want nothing", got)
	}

	addProcess(t, path, 100, map[string]string{"vram_51234": "4096"})
	addProcess(t, path, 200, map[string]string{"vram_51234": "5"})
	got := readOwners(t, o, 20)
	assertOwner(t, "used the driver", got[100], 1, true)
	assertSamples(t, "memory", got[100].Usage.Memory, map[uint32]uint64{testGPU: 4096})
	assertOwner(t, "opened before", got[200], 0, false)
	if got[200].Rounds != 1 {
		t.Errorf("first read: rounds = %d, want 1", got[200].Rounds)
	}

	delete(processes, 100)
	got = readOwners(t, o, 30)
	assertOwner(t, "ended, a child keeps the file", got[100], 1, true)
	if got[200].Rounds != 2 {
		t.Errorf("second read: rounds = %d, want 2", got[200].Rounds)
	}

	processes[200] = identity{startNs: 15, cgroupID: 2}
	assertOwner(t, "older process used the driver", readOwners(t, o, 40)[200], 2, true)

	removeAll(t, processPath(path, 200))
	if got = readOwners(t, o, 50); len(got) != 1 || len(o.directories) != 1 {
		t.Errorf("process ended: read() = %v, directories %v, want only process 100", got, o.directories)
	}
}

func TestReusedPid(t *testing.T) {
	path := t.TempDir()
	processes := fakeProcesses{}
	o := newOwners(path, processes.lookup)

	addProcess(t, path, 100, map[string]string{"vram_51234": "4096"})
	assertOwner(t, "opened before", readOwners(t, o, 20)[100], 0, false)

	processes[100] = identity{startNs: 25, cgroupID: 2}
	assertOwner(t, "old directory, new process", readOwners(t, o, 30)[100], 0, false)

	old := readOwners(t, o, 35)[100].Directory
	replaceProcess(t, path, 100, map[string]string{"vram_51234": "8"})
	got := readOwners(t, o, 40)[100]
	assertOwner(t, "new directory", got, 2, true)
	if old == 0 || got.Directory == 0 || got.Directory == old {
		t.Errorf("directory = %d after %d, want another one", got.Directory, old)
	}
	assertSamples(t, "memory", got.Usage.Memory, map[uint32]uint64{testGPU: 8})

	processes[100] = identity{startNs: 45, cgroupID: 3}
	assertOwner(t, "known directory, new process", readOwners(t, o, 50)[100], 2, true)

	replaceProcess(t, path, 100, nil)
	assertOwner(t, "directory of the new process", readOwners(t, o, 60)[100], 3, true)

	delete(processes, 100)
	replaceProcess(t, path, 100, nil)
	assertOwner(t, "reused before the first call", readOwners(t, o, 70)[100], 0, false)
}

func TestOwnersFromSnapshot(t *testing.T) {
	path := t.TempDir()
	o := newOwners(path, fakeProcesses{}.lookup)
	addProcess(t, path, 100, map[string]string{"vram_51234": "4096"})
	addProcess(t, path, 200, nil)

	inodes, err := o.inodes()
	if err != nil || len(inodes) != 2 {
		t.Fatalf("inodes() = %v, %v, want two processes", inodes, err)
	}
	for tgid, inode := range inodes {
		o.set(tgid, inode, uint64(tgid))
	}
	replaceProcess(t, path, 200, nil)

	got := readOwners(t, o, 20)
	assertOwner(t, "open at start", got[100], 100, true)
	assertOwner(t, "replaced after the snapshot", got[200], 0, false)
}

func TestOwnersProcessEndsWhileRead(t *testing.T) {
	path := t.TempDir()
	o := newOwners(path, fakeProcesses{100: {startNs: 1, cgroupID: 1}, 200: {startNs: 1, cgroupID: 2}}.lookup)
	addProcess(t, path, 200, map[string]string{"vram_51234": "7"})
	dir := addProcess(t, path, 100, nil)
	done := whileReading(t, filepath.Join(dir, "vram_51234"), "4096", func() { removeAll(t, dir) })

	got := readOwners(t, o, 20)
	<-done
	if len(got) != 1 {
		t.Errorf("read() = %v, want only process 200", got)
	}
	assertOwner(t, "other process", got[200], 2, true)
}

func TestOwnersErrors(t *testing.T) {
	path := t.TempDir()
	failed := errors.New("map closed")
	addProcess(t, path, 100, nil)

	o := newOwners(path, func(uint32) (identity, bool, error) { return identity{}, false, failed })
	if _, err := o.read(1); !errors.Is(err, failed) {
		t.Errorf("read() error = %v, want %v", err, failed)
	}

	removeAll(t, filepath.Join(path, procDir))
	writeFiles(t, path, map[string]string{procDir: ""})
	if _, err := o.read(1); err == nil {
		t.Error("proc is a file: read() error = nil, want an error")
	}
	if _, err := o.inodes(); err == nil {
		t.Error("proc is a file: inodes() error = nil, want an error")
	}
}
