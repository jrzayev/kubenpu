package modhook

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf/btf"
)

const btfPath = "/sys/kernel/btf"

func hasBTF(name string, builtIn bool) bool {
	if builtIn {
		name = "vmlinux"
	}

	_, err := os.Stat(filepath.Join(btfPath, name))
	return err == nil
}

func btfSymbols(name string, builtIn bool) (func(symbol string) bool, error) {
	load := func() (*btf.Spec, error) { return btf.LoadKernelModuleSpec(name) }
	if builtIn {
		load = btf.LoadKernelSpec
	}

	spec, err := load()
	if err != nil {
		return nil, fmt.Errorf("failed to load BTF of module %s: %w", name, err)
	}

	return func(symbol string) bool {
		var fn *btf.Func
		return spec.TypeByName(symbol, &fn) == nil
	}, nil
}

func programsPinModule() (bool, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return false, fmt.Errorf("failed to load kernel BTF: %w", err)
	}

	var aux *btf.Struct
	if err = spec.TypeByName("bpf_prog_aux", &aux); err != nil {
		return false, fmt.Errorf("failed to find bpf_prog_aux in kernel BTF: %w", err)
	}

	for _, member := range aux.Members {
		if member.Name == "mod" {
			return true, nil
		}
	}

	return false, nil
}
