package bpfutil

import (
	"errors"
	"os"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
)

func TestLoadOptions(t *testing.T) {
	if opts := LoadOptions(false); opts.Programs.LogLevel != 0 || opts.Programs.LogSizeStart != 0 {
		t.Errorf("LoadOptions(false) = %+v, want no verifier log", opts.Programs)
	}
	if opts := LoadOptions(true); opts.Programs.LogLevel != ebpf.LogLevelInstruction || opts.Programs.LogSizeStart != verifierLogSize {
		t.Errorf("LoadOptions(true) = %+v, want the verifier log", opts.Programs)
	}
}

func TestSumPerCPU(t *testing.T) {
	if os.Geteuid() != 0 || runtime.GOOS != "linux" {
		t.Skip("requires root to create eBPF maps")
	}

	counter, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 2})
	if err != nil {
		t.Fatalf("NewMap() error = %v", err)
	}
	defer func() { _ = counter.Close() }()

	values := make([]uint64, ebpf.MustPossibleCPU())
	want := uint64(0)
	for i := range values {
		values[i] = uint64(i + 1)
		want += values[i]
	}
	if err = counter.Put(uint32(1), values); err != nil {
		t.Fatalf("Put() error = %v", err)
	}

	for key, sum := range map[uint32]uint64{0: 0, 1: want} {
		got, sumErr := SumPerCPU(counter, key)
		if sumErr != nil || got != sum {
			t.Errorf("SumPerCPU(%d) = %d, %v, want %d", key, got, sumErr, sum)
		}
	}

	if _, err = SumPerCPU(counter, 2); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("SumPerCPU(2) error = %v, want %v", err, ebpf.ErrKeyNotExist)
	}
}
