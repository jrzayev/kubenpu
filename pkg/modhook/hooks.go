package modhook

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/jrzayev/kubenpu/pkg/bpfutil"
)

type Hook struct {
	Program string
	Symbol  string
	Exit    bool
}

type hookSet struct {
	hookType HookType
	handlers []Handler
	programs []*ebpf.Program
	links    []link.Link
	symbols  map[string]struct{}
}

func (h Handler) Hooks(hookType HookType) []Hook {
	entry, exit := "_kprobe", "_kretprobe"
	if hookType == HookFentry {
		entry, exit = "_fentry", "_fexit"
	}

	var hooks []Hook
	if h.Release != "" {
		hooks = append(hooks, Hook{Program: h.ReleaseProgram + entry, Symbol: h.Release})
	}

	return append(hooks,
		Hook{Program: h.Program + exit, Symbol: h.Ioctl, Exit: true},
		Hook{Program: h.Program + entry, Symbol: h.Ioctl},
	)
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
			errs = append(errs, fmt.Errorf("failed to close hook: %w", err))
		}
	}
	s.links = nil

	for _, program := range s.programs {
		if err := program.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close program: %w", err))
		}
	}
	s.programs = nil

	return errors.Join(errs...)
}

func (t *Tracer) loadPrograms(hooks []Hook) (map[string]*ebpf.Program, error) {
	spec := t.spec.Copy()
	spec.Variables = nil

	programs := make(map[string]*ebpf.ProgramSpec, len(hooks))
	for _, h := range hooks {
		program, ok := spec.Programs[h.Program]
		if !ok {
			return nil, fmt.Errorf("program %s not found in bpf spec", h.Program)
		}
		if program.Type == ebpf.Tracing {
			program.AttachTo = h.Symbol
		}
		programs[h.Program] = program
	}
	spec.Programs = programs

	for name := range spec.Maps {
		if _, ok := t.objects.Maps[name]; !ok {
			delete(spec.Maps, name)
		}
	}

	opts := bpfutil.LoadOptions(t.opts.Debug)
	opts.MapReplacements = t.objects.Maps

	collection, err := ebpf.NewCollectionWithOptions(spec, *opts)
	if err != nil {
		return nil, fmt.Errorf("failed to load %s programs: %w", t.opts.Name, err)
	}
	defer collection.Close()

	loaded := make(map[string]*ebpf.Program, len(hooks))
	for _, h := range hooks {
		loaded[h.Program] = collection.DetachProgram(h.Program)
	}

	return loaded, nil
}

func attachHook(program *ebpf.Program, h Hook) (link.Link, error) {
	switch {
	case program.Type() == ebpf.Tracing:
		return link.AttachTracing(link.TracingOptions{Program: program})
	case h.Exit:
		return link.Kretprobe(h.Symbol, program, nil)
	}

	return link.Kprobe(h.Symbol, program, nil)
}

func (t *Tracer) attachHooks(handlers []Handler, hookType HookType) (*hookSet, error) {
	set := &hookSet{hookType: hookType, handlers: handlers, symbols: make(map[string]struct{})}

	var hooks []Hook
	for _, h := range handlers {
		hooks = append(hooks, h.Hooks(hookType)...)
	}

	programs, err := t.loadPrograms(hooks)
	if err != nil {
		return nil, err
	}
	for _, program := range programs {
		set.programs = append(set.programs, program)
	}

	for _, h := range hooks {
		l, err := attachHook(programs[h.Program], h)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("failed to attach %s hook to %s: %w", hookType, h.Symbol, err), set.close())
		}
		set.links = append(set.links, l)
		set.symbols[h.Symbol] = struct{}{}
	}

	return set, nil
}

func availableHandlers(m Module, exists func(symbol string) bool) ([]Handler, []string) {
	var available []Handler
	var missing []string

	for _, h := range m.Handlers {
		if !exists(h.Ioctl) {
			missing = append(missing, h.Ioctl)
			continue
		}
		if h.Release != "" && !exists(h.Release) {
			missing = append(missing, h.Release)
			h.Release = ""
		}
		available = append(available, h)
	}

	return available, missing
}
