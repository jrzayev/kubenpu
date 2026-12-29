package main

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/vfio"
)

const (
	testTPU      = "0000:00:04.0"
	testOtherTPU = "0000:00:05.0"
	testCdevTPU  = "0000:00:06.0"
	testVfio     = 240
)

type fakeVfio struct {
	files      []vfio.OpenFile
	mappings   []vfio.Mapping
	interrupts []vfio.Interrupts
	err        error
}

func (f *fakeVfio) OpenFiles() ([]vfio.OpenFile, error)    { return f.files, nil }
func (f *fakeVfio) Mappings() ([]vfio.Mapping, error)      { return f.mappings, nil }
func (f *fakeVfio) Interrupts() ([]vfio.Interrupts, error) { return f.interrupts, f.err }

func newTestVfioTrace(source vfioSource) *vfioTrace {
	devices := []discovery.Device{
		{DriverName: "vfio-pci", PciID: "1ae0:0063", PciAddress: testTPU, Nodes: []discovery.Node{{Major: testVfio}}},
		{DriverName: "vfio-pci", PciID: "1ae0:0063", PciAddress: testOtherTPU, Nodes: []discovery.Node{{Major: testVfio, Minor: 1}}},
		{DriverName: "vfio-pci", PciID: "1ae0:0063", PciAddress: testCdevTPU},
	}

	return newVfioTrace(source, newTraceAggregator(func(uint32) string { return "libtpu" }), devices)
}

func TestVfioTraceDevices(t *testing.T) {
	devices := []discovery.Device{
		{DriverName: "vfio-pci", PciID: "1ae0:0063", PciAddress: testTPU},
		{DriverName: "vfio-pci", PciID: "8086:5917", PciAddress: testOtherTPU},
		{DriverName: "i915", PciAddress: "0000:00:02.0"},
		{DriverName: "nvidia", PciAddress: testGPU},
	}

	var got []string
	for _, d := range vfioTraceDevices(devices) {
		got = append(got, d.PciAddress)
	}
	if want := []string{testTPU, testOtherTPU}; !slices.Equal(got, want) {
		t.Errorf("vfioTraceDevices() = %v, want %v", got, want)
	}
}

func TestVfioTrace(t *testing.T) {
	file := func(tgid, minor uint32, seeded bool) vfio.OpenFile {
		return vfio.OpenFile{Process: vfio.Process{TGID: tgid}, Major: testVfio, Minor: minor, Seeded: seeded}
	}
	mapping := func(tgid uint32, bytes uint64, seeded bool) vfio.Mapping {
		return vfio.Mapping{Process: vfio.Process{TGID: tgid}, Bytes: bytes, Seeded: seeded}
	}
	interrupts := func(tgid uint32, device, vector string, count uint64) vfio.Interrupts {
		return vfio.Interrupts{Process: vfio.Process{TGID: tgid}, PciAddress: device, Vector: vector, Count: count}
	}

	source := &fakeVfio{
		files: []vfio.OpenFile{
			file(1, 0, false), file(1, 1, false), file(2, 0, true), file(3, 0, false), file(4, 0, false), file(5, 0, false),
		},
		mappings: []vfio.Mapping{
			mapping(1, 100, false), mapping(1, 20, false), mapping(2, 5, true), mapping(3, 700, false),
			mapping(6, 9, true), mapping(9, 1, false),
		},
	}
	trace := newTestVfioTrace(source)
	if err := trace.read(); err != nil {
		t.Fatalf("read() error = %v", err)
	}

	source.files = []vfio.OpenFile{file(1, 0, false), file(1, 1, false), file(2, 0, true), file(4, 0, false), file(6, 0, false)}
	source.mappings = []vfio.Mapping{mapping(1, 80, false), mapping(6, 9, true), mapping(6, 3, false)}
	source.interrupts = []vfio.Interrupts{
		interrupts(1, testTPU, "10", 25), interrupts(1, testTPU, "unknown", 4), interrupts(1, testTPU, "9", 1),
		interrupts(1, testTPU, "10", 10), interrupts(1, testTPU, "37", 2), interrupts(1, testTPU, "2", 0),
		interrupts(1, testOtherTPU, "0", 0), interrupts(2, testTPU, "1", 7), interrupts(8, testCdevTPU, "0", 3),
	}
	if err := trace.read(); err != nil {
		t.Fatalf("read() error = %v", err)
	}

	var buf bytes.Buffer
	printVfio(&buf, trace.rows(), time.Second)
	printVfioChannels(&buf, trace.channels())

	var got []string
	for line := range strings.Lines(buf.String()) {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}

	want := []string{
		"PID COMM DEVICE VENDOR OPEN INTERRUPTS PROCESS DMA BYTES",
		"1 libtpu 0000:00:04.0 tpu yes 42 120",
		"1 libtpu 0000:00:05.0 tpu yes 0 120",
		"2 libtpu 0000:00:04.0 tpu yes 7 unknown",
		"3 libtpu 0000:00:04.0 tpu no 0 700",
		"4 libtpu 0000:00:04.0 tpu yes 0 0",
		"5 libtpu 0000:00:04.0 tpu no 0 unknown",
		"6 libtpu 0000:00:04.0 tpu yes 0 unknown",
		"8 libtpu 0000:00:06.0 tpu unknown 3 unknown",
		"PID COMM DEVICE CHANNEL INTERRUPTS",
		"1 libtpu 0000:00:04.0 9 1",
		"1 libtpu 0000:00:04.0 10 35",
		"1 libtpu 0000:00:04.0 37 2",
		"1 libtpu 0000:00:04.0 unknown 4",
		"2 libtpu 0000:00:04.0 1 7",
		"8 libtpu 0000:00:06.0 0 3",
	}
	if !slices.Equal(got, want) {
		t.Errorf("printVfio() =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVfioTraceWithoutUse(t *testing.T) {
	trace := newTestVfioTrace(&fakeVfio{})
	if err := trace.read(); err != nil {
		t.Fatalf("read() error = %v", err)
	}

	var buf bytes.Buffer
	printVfio(&buf, trace.rows(), 10*time.Second)
	if want := "no process used a VFIO device in 10s\n"; buf.String() != want {
		t.Errorf("printVfio() = %q, want %q", buf.String(), want)
	}
	if channels := trace.channels(); len(channels) != 0 {
		t.Errorf("channels() = %+v, want none", channels)
	}
}

func TestVfioTraceReadError(t *testing.T) {
	want := errors.New("read failed")
	if err := newTestVfioTrace(&fakeVfio{err: want}).read(); !errors.Is(err, want) {
		t.Errorf("read() error = %v, want %v", err, want)
	}
}
