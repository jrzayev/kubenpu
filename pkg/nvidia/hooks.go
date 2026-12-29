package nvidia

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/jrzayev/kubenpu/pkg/bpfutil"
)

type hook struct {
	program string
	symbol  string
	exit    bool
}

type hookSet struct {
	hookType HookType
	handlers []handler
	programs []*ebpf.Program
	links    []link.Link
	symbols  map[string]struct{}
}

func (h handler) hooks(hookType HookType) []hook {
	var hooks []hook

	switch {
	case h.index == handlerRM && hookType == HookFentry:
		hooks = []hook{
			{program: "kubenpu_nvidia_rm_fexit", symbol: h.ioctl, exit: true},
			{program: "kubenpu_nvidia_rm_fentry", symbol: h.ioctl},
		}
	case h.index == handlerRM:
		hooks = []hook{
			{program: "kubenpu_nvidia_rm_kretprobe", symbol: h.ioctl, exit: true},
			{program: "kubenpu_nvidia_rm_kprobe", symbol: h.ioctl},
		}
	case hookType == HookFentry:
		hooks = []hook{
			{program: "kubenpu_nvidia_uvm_fexit", symbol: h.ioctl, exit: true},
			{program: "kubenpu_nvidia_uvm_fentry", symbol: h.ioctl},
		}
	default:
		hooks = []hook{
			{program: "kubenpu_nvidia_uvm_kretprobe", symbol: h.ioctl, exit: true},
			{program: "kubenpu_nvidia_uvm_kprobe", symbol: h.ioctl},
		}
	}

	if h.release == "" {
		return hooks
	}

	release := hook{program: "kubenpu_nvidia_close_kprobe", symbol: h.release}
	if hookType == HookFentry {
		release.program = "kubenpu_nvidia_close_fentry"
	}

	return append([]hook{release}, hooks...)
}

func (s *hookSet) tracksRelease() bool {
	for _, h := range s.handlers {
		if h.index == handlerRM && h.release != "" {
			return true
		}
	}

	return false
}

func (s *hookSet) pins(programsPinModule bool) int {
	switch {
	case s == nil || s.hookType != HookFentry:
		return 0
	case programsPinModule:
		return len(s.programs)
	}

	return len(s.symbols)
}

func (s *hookSet) close() error {
	if s == nil {
		return nil
	}

	var errs []error
	for i := len(s.links) - 1; i >= 0; i-- {
		if err := s.links[i].Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close nvidia hook: %w", err))
		}
	}
	s.links = nil

	for _, program := range s.programs {
		if err := program.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close nvidia program: %w", err))
		}
	}
	s.programs = nil

	return errors.Join(errs...)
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

func (t *Tracer) loadPrograms(hooks []hook) (map[string]*ebpf.Program, error) {
	spec := t.spec.Copy()
	spec.Variables = nil

	programs := make(map[string]*ebpf.ProgramSpec, len(hooks))
	for _, h := range hooks {
		program, ok := spec.Programs[h.program]
		if !ok {
			return nil, fmt.Errorf("program %s not found in bpf spec", h.program)
		}
		if program.Type == ebpf.Tracing {
			program.AttachTo = h.symbol
		}
		programs[h.program] = program
	}
	spec.Programs = programs

	replacements := t.sharedMaps()
	for name := range spec.Maps {
		if _, ok := replacements[name]; !ok {
			delete(spec.Maps, name)
		}
	}

	opts := bpfutil.LoadOptions(t.opts.Debug)
	opts.MapReplacements = replacements

	collection, err := ebpf.NewCollectionWithOptions(spec, *opts)
	if err != nil {
		return nil, fmt.Errorf("failed to load nvidia programs: %w", err)
	}
	defer collection.Close()

	loaded := make(map[string]*ebpf.Program, len(hooks))
	for _, h := range hooks {
		loaded[h.program] = collection.DetachProgram(h.program)
	}

	return loaded, nil
}

func attachHook(program *ebpf.Program, h hook) (link.Link, error) {
	switch {
	case program.Type() == ebpf.Tracing:
		return link.AttachTracing(link.TracingOptions{Program: program})
	case h.exit:
		return link.Kretprobe(h.symbol, program, nil)
	}

	return link.Kprobe(h.symbol, program, nil)
}

func (t *Tracer) attachHooks(handlers []handler, hookType HookType) (*hookSet, error) {
	set := &hookSet{hookType: hookType, handlers: handlers, symbols: make(map[string]struct{})}

	var hooks []hook
	for _, h := range handlers {
		hooks = append(hooks, h.hooks(hookType)...)
	}

	programs, err := t.loadPrograms(hooks)
	if err != nil {
		return nil, err
	}
	for _, program := range programs {
		set.programs = append(set.programs, program)
	}

	for _, h := range hooks {
		l, err := attachHook(programs[h.program], h)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("failed to attach %s hook to %s: %w", hookType, h.symbol, err), set.close())
		}
		set.links = append(set.links, l)
		set.symbols[h.symbol] = struct{}{}
	}

	return set, nil
}

func availableHandlers(m module, exists func(symbol string) bool) ([]handler, []string) {
	var available []handler
	var missing []string

	for _, h := range m.handlers {
		if !exists(h.ioctl) {
			missing = append(missing, h.ioctl)
			continue
		}
		if h.release != "" && !exists(h.release) {
			missing = append(missing, h.release)
			h.release = ""
		}
		available = append(available, h)
	}

	return available, missing
}

func moduleBTFSymbols(name string) (func(symbol string) bool, error) {
	spec, err := btf.LoadKernelModuleSpec(name)
	if err != nil {
		return nil, fmt.Errorf("failed to load BTF of module %s: %w", name, err)
	}

	return func(symbol string) bool {
		var fn *btf.Func
		return spec.TypeByName(symbol, &fn) == nil
	}, nil
}
