package main

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const (
	methodNone       = "none"
	methodKprobe     = "kprobe"
	methodFentry     = "fentry"
	methodTracepoint = "tracepoint"

	tracepointGroup = "nvidia_rs"
	tracepointName  = "rm_alloc"

	callsPerRound = 1000
	maxRounds     = 1000
)

var ioctlFunctions = map[string]string{
	driverNvidia:   "nvidia_unlocked_ioctl",
	driverNvidiaRs: "nv_rs_rmapi_ioctl_entry",
}

type costMethod struct {
	name  string
	times []time.Duration
	hits  uint64
}

func parseMethods(text, driver string) ([]*costMethod, error) {
	var methods []*costMethod

	for _, name := range strings.Split(text, ",") {
		switch {
		case name == methodNone, name == methodKprobe, name == methodFentry:
		case name == methodTracepoint && driver == driverNvidiaRs:
		case name == methodTracepoint:
			return nil, fmt.Errorf("driver %s has no tracepoint", driver)
		default:
			return nil, fmt.Errorf("unknown method %q", name)
		}
		methods = append(methods, &costMethod{name: name})
	}

	return methods, nil
}

func (m *costMethod) hitsPerCall() uint64 {
	switch m.name {
	case methodKprobe, methodFentry:
		return 4
	case methodTracepoint:
		return 1
	}

	return 0
}

func (m *costMethod) median() time.Duration {
	sorted := slices.Sorted(slices.Values(m.times))
	if len(sorted) == 0 {
		return 0
	}

	return sorted[len(sorted)/2]
}

func (m *costMethod) mean() time.Duration {
	if len(m.times) == 0 {
		return 0
	}

	var total time.Duration
	for _, t := range m.times {
		total += t
	}

	return total / time.Duration(len(m.times))
}

func loadCounter(spec *ebpf.ProgramSpec, counter *ebpf.Map) (*ebpf.Program, error) {
	spec.License = "GPL"
	spec.Instructions = asm.Instructions{
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, counter.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
		asm.Mov.Imm(asm.R1, 1),
		asm.AddAtomic.Mem(asm.R0, asm.R1, asm.DWord, 0),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	}

	return ebpf.NewProgram(spec)
}

func (m *costMethod) attach(driver string, counter *ebpf.Map) (links []link.Link, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(fmt.Errorf("attach %s: %w", m.name, err), closeLinks(links))
		}
	}()

	function := ioctlFunctions[driver]
	add := func(spec *ebpf.ProgramSpec, attach func(*ebpf.Program) (link.Link, error)) error {
		program, perr := loadCounter(spec, counter)
		if perr != nil {
			return perr
		}
		defer func() { _ = program.Close() }()

		l, perr := attach(program)
		if perr == nil {
			links = append(links, l)
		}
		return perr
	}
	tracing := func(program *ebpf.Program) (link.Link, error) {
		return link.AttachTracing(link.TracingOptions{Program: program})
	}

	switch m.name {
	case methodKprobe:
		err = errors.Join(
			add(&ebpf.ProgramSpec{Type: ebpf.Kprobe}, func(program *ebpf.Program) (link.Link, error) {
				return link.Kprobe(function, program, nil)
			}),
			add(&ebpf.ProgramSpec{Type: ebpf.Kprobe}, func(program *ebpf.Program) (link.Link, error) {
				return link.Kretprobe(function, program, nil)
			}),
		)
	case methodFentry:
		err = errors.Join(
			add(&ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry, AttachTo: function}, tracing),
			add(&ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFExit, AttachTo: function}, tracing),
		)
	case methodTracepoint:
		err = add(&ebpf.ProgramSpec{Type: ebpf.TracePoint}, func(program *ebpf.Program) (link.Link, error) {
			return link.Tracepoint(tracepointGroup, tracepointName, program, nil)
		})
	}

	return links, err
}

func closeLinks(links []link.Link) error {
	var errs []error
	for _, l := range links {
		errs = append(errs, l.Close())
	}

	return errors.Join(errs...)
}

func (m *costMethod) round(s *session, driver string) (err error) {
	counter, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1})
	if err != nil {
		return fmt.Errorf("create counter: %w", err)
	}
	defer func() { err = errors.Join(err, counter.Close()) }()

	links, err := m.attach(driver, counter)
	if err != nil {
		return err
	}

	for range callsPerRound {
		s.client = 0
		start := time.Now()
		client, cerr := s.alloc(0, 0, classClient, 0, layout{access: true})
		m.times = append(m.times, time.Since(start))
		if cerr == nil {
			s.client = client
			cerr = s.free(0, client)
		}
		if cerr != nil {
			return errors.Join(fmt.Errorf("allocate client: %w", cerr), closeLinks(links))
		}
	}

	if err = closeLinks(links); err != nil {
		return err
	}

	var hits uint64
	if err = counter.Lookup(uint32(0), &hits); err != nil {
		return fmt.Errorf("read counter: %w", err)
	}
	if want := m.hitsPerCall() * callsPerRound; hits < want {
		return fmt.Errorf("%s hooks ran %d times for %d calls, want %d", m.name, hits, callsPerRound, want)
	}
	m.hits += hits

	return nil
}

func measureCost(ctx context.Context, cfg config) (err error) {
	methods, err := parseMethods(cfg.cost, cfg.driver)
	if err != nil {
		return err
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	s := &session{}
	if s.control, err = unix.Open(controlPath, unix.O_RDWR|unix.O_CLOEXEC, 0); err != nil {
		return fmt.Errorf("open %s: %w", controlPath, err)
	}
	defer func() { err = errors.Join(err, s.close()) }()

	failed := make(map[string]error)
	for range cfg.rounds {
		for _, m := range methods {
			if failed[m.name] != nil {
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed[m.name] = m.round(s, cfg.driver)
		}
	}

	var errs []error
	for _, m := range methods {
		if failed[m.name] != nil {
			errs = append(errs, failed[m.name])
			continue
		}
		fmt.Printf("%-10s median %6d ns, mean %6d ns, %d calls, hooks ran %d times\n",
			m.name, m.median().Nanoseconds(), m.mean().Nanoseconds(), len(m.times), m.hits)
	}

	return errors.Join(errs...)
}
