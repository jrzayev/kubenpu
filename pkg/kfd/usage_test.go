package kfd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	testGPU      = 51234
	testOtherGPU = 7301
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()

	for name, data := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}
}

func addProcess(t *testing.T, path string, tgid uint32, files map[string]string) string {
	t.Helper()

	dir := processPath(path, tgid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	writeFiles(t, dir, files)

	return dir
}

func removeAll(t *testing.T, path string) {
	t.Helper()

	if err := os.RemoveAll(path); err != nil {
		t.Fatalf("RemoveAll() error = %v", err)
	}
}

func whileReading(t *testing.T, path, data string, change func()) <-chan struct{} {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := unix.Mkfifo(path, 0o644); err != nil {
		t.Fatalf("Mkfifo() error = %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Errorf("OpenFile() error = %v", err)
			return
		}
		change()
		if _, err = file.WriteString(data); err != nil {
			t.Errorf("WriteString() error = %v", err)
		}
		if err = file.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()

	return done
}

func assertSamples(t *testing.T, name string, got map[uint32]Sample, want map[uint32]uint64) {
	t.Helper()

	known := 0
	for gpu, sample := range got {
		if sample.Err != nil {
			continue
		}
		known++
		if value, ok := want[gpu]; !ok || value != sample.Value {
			t.Errorf("%s of GPU %d = %d, want %d, %t", name, gpu, sample.Value, value, ok)
		}
	}
	if known != len(want) {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func TestReadUsage(t *testing.T) {
	tests := []struct {
		name   string
		files  map[string]string
		memory map[uint32]uint64
		busy   map[uint32]uint64
	}{
		{name: "no files"},
		{
			"one GPU",
			map[string]string{"pasid": "32769\n", "vram_51234": "4096\n", "sdma_51234": "7\n", "stats_51234/evicted_ms": "0\n", "stats_51234/cu_occupancy": "12\n"},
			map[uint32]uint64{testGPU: 4096}, map[uint32]uint64{testGPU: 12},
		},
		{
			"two GPUs",
			map[string]string{"vram_51234": "4096\n", "vram_7301": "0\n", "stats_51234/cu_occupancy": "0\n", "stats_7301/cu_occupancy": "304\n"},
			map[uint32]uint64{testGPU: 4096, testOtherGPU: 0}, map[uint32]uint64{testGPU: 0, testOtherGPU: 304},
		},
		{
			"contexts",
			map[string]string{
				"vram_51234": "1000", "context_1/vram_51234": "20", "context_2/vram_51234": "3", "context_2/vram_7301": "5",
				"stats_51234/cu_occupancy": "1", "context_1/stats_51234/cu_occupancy": "2",
			},
			map[uint32]uint64{testGPU: 1023, testOtherGPU: 5}, map[uint32]uint64{testGPU: 3},
		},
		{
			"GPU without busy compute units",
			map[string]string{"vram_51234": "4096", "stats_51234/evicted_ms": "0"},
			map[uint32]uint64{testGPU: 4096}, nil,
		},
		{
			"failing file",
			map[string]string{"vram_51234/x": "", "vram_7301": "1", "stats_7301/cu_occupancy": "", "stats_51234/cu_occupancy": "2"},
			map[uint32]uint64{testOtherGPU: 1}, map[uint32]uint64{testGPU: 2},
		},
		{
			"failing file of a context",
			map[string]string{"vram_51234": "4096", "context_1/vram_51234": "-1", "vram_7301": "1", "context_1/vram_7301": "2"},
			map[uint32]uint64{testOtherGPU: 3}, nil,
		},
		{
			"other files",
			map[string]string{"vram_": "1", "vram_x": "1", "vram_51234_old": "1", "context_x/vram_51234": "1", "counters_51234/faults": "1"},
			nil, nil,
		},
		{
			"large values",
			map[string]string{"vram_4294967295": "274877906944"},
			map[uint32]uint64{4294967295: 256 << 30}, nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := t.TempDir()
			addProcess(t, path, 100, tt.files)

			processes, err := ReadUsage(path)
			if err != nil || len(processes) != 1 {
				t.Fatalf("ReadUsage() = %v, %v, want one process", processes, err)
			}
			assertSamples(t, "memory", processes[100].Memory, tt.memory)
			assertSamples(t, "busy compute units", processes[100].Busy, tt.busy)
		})
	}
}

func TestReadUsageErrors(t *testing.T) {
	path := t.TempDir()
	if processes, err := ReadUsage(path); err != nil || len(processes) != 0 {
		t.Errorf("without the driver: ReadUsage() = %v, %v, want nothing", processes, err)
	}

	addProcess(t, path, 100, map[string]string{"stats_51234/evicted_ms": "0", "vram_51234": "x"})
	writeFiles(t, filepath.Join(path, procDir), map[string]string{"self/vram_51234": "1", "-1/vram_51234": "1"})
	processes, err := ReadUsage(path)
	if err != nil || len(processes) != 1 {
		t.Fatalf("ReadUsage() = %v, %v, want one process", processes, err)
	}
	if err = processes[100].Busy[testGPU].Err; !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("busy compute units error = %v, want not exist", err)
	}
	if err = processes[100].Memory[testGPU].Err; err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("memory error = %v, want an invalid value", err)
	}

	writeFiles(t, path, map[string]string{"proc/200": ""})
	if _, err = ReadUsage(path); err == nil {
		t.Error("process that is a file: ReadUsage() error = nil, want an error")
	}
}

func TestProcessEndsWhileRead(t *testing.T) {
	path := t.TempDir()
	addProcess(t, path, 200, map[string]string{"vram_51234": "7"})
	dir := addProcess(t, path, 100, map[string]string{"stats_51234/cu_occupancy": "3"})
	done := whileReading(t, filepath.Join(dir, "vram_51234"), "4096", func() { removeAll(t, dir) })

	processes, err := ReadUsage(path)
	<-done
	if err != nil {
		t.Fatalf("ReadUsage() error = %v", err)
	}
	if _, ok := processes[100]; ok || len(processes) != 1 {
		t.Errorf("ReadUsage() = %v, want only process 200", processes)
	}
}

func TestFilesChangeWhileRead(t *testing.T) {
	tests := []struct {
		name    string
		removed string
		added   string
		ended   bool
	}{
		{"memory of a GPU removed", "vram_7301", "", true},
		{"busy compute units of a GPU removed", "stats_7301", "", true},
		{"queue removed", "queues/1", "", false},
		{"context added", "", "context_3/vram_51234", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := t.TempDir()
			dir := addProcess(t, path, 100, map[string]string{
				"vram_7301": "5", "stats_7301/cu_occupancy": "3", "stats_51234/cu_occupancy": "1", "queues/1/size": "1",
			})
			done := whileReading(t, filepath.Join(dir, "vram_51234"), "4096", func() {
				if tt.removed != "" {
					removeAll(t, filepath.Join(dir, tt.removed))
				}
				if tt.added != "" {
					writeFiles(t, dir, map[string]string{tt.added: "1"})
				}
			})

			usage, _, err := readUsage(dir)
			<-done
			if tt.ended {
				if !errors.Is(err, errEnded) {
					t.Errorf("readUsage() error = %v, want %v", err, errEnded)
				}
				return
			}
			if err != nil {
				t.Fatalf("readUsage() error = %v", err)
			}
			assertSamples(t, "memory", usage.Memory, map[uint32]uint64{testGPU: 4096, testOtherGPU: 5})
			assertSamples(t, "busy compute units", usage.Busy, map[uint32]uint64{testGPU: 1, testOtherGPU: 3})
		})
	}
}

func TestProcessReplacedWhileRead(t *testing.T) {
	path := t.TempDir()
	dir := addProcess(t, path, 100, nil)
	next := addProcess(t, path, 300, map[string]string{"vram_51234": "9"})
	done := whileReading(t, filepath.Join(dir, "vram_51234"), "4096", func() {
		removeAll(t, dir)
		if err := os.Rename(next, dir); err != nil {
			t.Errorf("Rename() error = %v", err)
		}
	})

	_, _, err := readUsage(dir)
	<-done
	if !errors.Is(err, errEnded) {
		t.Errorf("readUsage() error = %v, want %v", err, errEnded)
	}
}

func TestContextEndsWhileRead(t *testing.T) {
	path := t.TempDir()
	dir := addProcess(t, path, 100, map[string]string{"vram_51234": "4096", "context_2/vram_51234": "5"})
	context := filepath.Join(dir, "context_1")
	done := whileReading(t, filepath.Join(context, "vram_51234"), "1000", func() { removeAll(t, context) })

	processes, err := ReadUsage(path)
	<-done
	if err != nil {
		t.Fatalf("ReadUsage() error = %v", err)
	}
	assertSamples(t, "memory", processes[100].Memory, map[uint32]uint64{testGPU: 4101})
}

func TestAddSample(t *testing.T) {
	failed := errors.New("failed")
	samples := make(map[string]Sample)

	for _, sample := range []Sample{{Value: 1}, {Value: 2}, {Err: failed}, {Value: 4}} {
		AddSample(samples, "failed", sample)
	}
	for i := range 3 {
		AddSample(samples, strconv.Itoa(i%2), Sample{Value: 5})
	}

	if samples["0"] != (Sample{Value: 10}) || samples["1"] != (Sample{Value: 5}) {
		t.Errorf("samples = %v, want 10 and 5", samples)
	}
	if !errors.Is(samples["failed"].Err, failed) {
		t.Errorf("failed sample = %v, want an error", samples["failed"])
	}
}
