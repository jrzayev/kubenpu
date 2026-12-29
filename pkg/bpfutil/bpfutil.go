package bpfutil

import "github.com/cilium/ebpf"

const verifierLogSize = 64 * 1024

func LoadOptions(debug bool) *ebpf.CollectionOptions {
	opts := &ebpf.CollectionOptions{}
	if debug {
		opts.Programs = ebpf.ProgramOptions{
			LogLevel:     ebpf.LogLevelInstruction,
			LogSizeStart: verifierLogSize,
		}
	}

	return opts
}

func SumPerCPU(counter *ebpf.Map, key uint32) (uint64, error) {
	var perCPU []uint64
	if err := counter.Lookup(&key, &perCPU); err != nil {
		return 0, err
	}

	var total uint64
	for _, v := range perCPU {
		total += v
	}

	return total, nil
}
