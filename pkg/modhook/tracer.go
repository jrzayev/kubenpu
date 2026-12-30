package modhook

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/jrzayev/kubenpu/pkg/bpfutil"
	"github.com/jrzayev/kubenpu/pkg/loader"
)

const (
	PollInterval = 500 * time.Millisecond

	handoverDelay = 1200 * time.Millisecond
	idleDelay     = 2 * time.Second
	busyDelay     = 5 * time.Second
	retryDelay    = 30 * time.Second
)

const (
	configMapSuffix   = "_config"
	eventsMapSuffix   = "_events"
	countersMapSuffix = "_counters"
)

const (
	counterDropped = iota
	counterUnreadable
	counterMissed
)

type Options struct {
	Name       string
	ModulePath string
	Modules    []Module
	Debug      bool
	KprobeOnly bool
	Handover   time.Duration
	Changed    func()
	Attached   func(module string, handlers []Handler) error
	Detached   func(handlers []Handler) error
}

type Objects struct {
	Maps        map[string]*ebpf.Map
	ProcessExit *ebpf.Program
}

type Settings struct {
	KnownSinceNs uint64
	Hooks        [maxHandlers]uint32
}

type tracedModule struct {
	Module
	id        uint64
	builtIn   bool
	hooks     *hookSet
	retired   *hookSet
	retiredAt time.Time
	changedAt time.Time
	retryAt   time.Time
	fentry    bool
	lastError string
}

type Tracer struct {
	opts     Options
	spec     *ebpf.CollectionSpec
	objects  Objects
	exitLink link.Link
	reader   *ringbuf.Reader
	modules  []*tracedModule
	settings Settings

	programsPinModule bool

	closeOnce       sync.Once
	closeReaderOnce sync.Once
}

func New(opts Options, spec *ebpf.CollectionSpec, objects Objects) (*Tracer, error) {
	pinned, err := programsPinModule()
	if err != nil {
		return nil, err
	}

	if opts.Handover == 0 {
		opts.Handover = handoverDelay
	}

	t := &Tracer{opts: opts, spec: spec, objects: objects, programsPinModule: pinned}
	for _, m := range opts.Modules {
		t.modules = append(t.modules, &tracedModule{Module: m})
	}

	if t.reader, err = ringbuf.NewReader(t.sharedMap(eventsMapSuffix)); err != nil {
		return nil, fmt.Errorf("failed to create %s ring buffer reader: %w", opts.Name, err)
	}

	t.exitLink, err = link.AttachTracing(link.TracingOptions{Program: objects.ProcessExit})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to attach process exit hook: %w", err), t.Close())
	}

	return t, nil
}

func (t *Tracer) sharedMap(suffix string) *ebpf.Map {
	return t.objects.Maps[t.opts.Name+suffix]
}

func (t *Tracer) Update(now time.Time) error {
	var errs []error

	for _, m := range t.modules {
		err := t.updateModule(m, now)
		if err == nil || err.Error() == m.lastError {
			continue
		}

		m.lastError = err.Error()
		errs = append(errs, fmt.Errorf("module %s: %w", m.Name, err))
	}

	return errors.Join(errs...)
}

func (t *Tracer) updateModule(m *tracedModule, now time.Time) error {
	state, err := readModule(t.opts.ModulePath, m.Name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if m.id != 0 && m.id != state.id {
		err = t.detach(m)
		t.opts.Changed()
		log.Printf("%s: module %s unloaded", t.opts.Name, m.Name)
		if err != nil {
			return err
		}
	}

	switch {
	case state.id == 0:
		return nil
	case m.id == 0:
		m.id, m.builtIn = state.id, state.builtIn
		t.opts.Changed()
		return t.attach(m, now)
	case m.hooks == nil:
		if m.retryAt.IsZero() || now.Before(m.retryAt) {
			return nil
		}
		return t.attach(m, now)
	case m.retired != nil:
		pins := m.hooks.pins(t.programsPinModule) + m.retired.pins(t.programsPinModule)
		handover := t.opts.Handover
		if m.retired.hookType == HookFentry {
			handover = handoverDelay
		}
		if state.users > pins && now.Sub(m.retiredAt) < handover {
			return nil
		}
		err = m.retired.close()
		m.retired = nil
		return err
	}

	return t.balance(m, state, now)
}

func (t *Tracer) attach(m *tracedModule, now time.Time) error {
	m.retryAt = time.Time{}

	if other := t.conflict(m); other != "" {
		log.Printf("%s: module %s is not traced, module %s is already traced", t.opts.Name, m.Name, other)
		return nil
	}

	set, reason, err := t.attachFentry(m)
	if err != nil {
		reason = err.Error()
	}

	if set == nil {
		set, err = t.attachKprobe(m)
	}
	if err != nil {
		m.retryAt = now.Add(retryDelay)
		return err
	}
	if set == nil {
		log.Printf("%s: module %s is not traced", t.opts.Name, m.Name)
		return nil
	}

	m.hooks = set
	m.fentry = set.hookType == HookFentry
	m.changedAt = time.Time{}
	if err = t.setHooks(set); err != nil {
		return err
	}
	err = t.opts.Attached(m.Name, set.handlers)
	t.logHooks(m.Name, set, reason)

	return err
}

func (t *Tracer) conflict(m *tracedModule) string {
	for _, other := range t.modules {
		if other == m || other.hooks == nil {
			continue
		}

		for _, h := range m.Handlers {
			if t.settings.Hooks[h.Index] != uint32(HookNone) {
				return other.Name
			}
		}
	}

	return ""
}

func (t *Tracer) attachFentry(m *tracedModule) (*hookSet, string, error) {
	if t.opts.KprobeOnly {
		return nil, "fentry is turned off", nil
	}

	if !hasBTF(m.Name, m.builtIn) {
		return nil, "no module BTF", nil
	}

	exists, err := btfSymbols(m.Name, m.builtIn)
	if err != nil {
		return nil, "", err
	}

	handlers, missing := availableHandlers(m.Module, exists)
	if len(missing) > 0 {
		return nil, strings.Join(missing, ", ") + " not found in module BTF", nil
	}

	set, err := t.attachHooks(m, handlers, HookFentry)
	if errors.Is(err, ebpf.ErrNotSupported) {
		return nil, "fentry not available, a module needs CAP_SYS_ADMIN", nil
	}

	return set, "", err
}

func (t *Tracer) attachKprobe(m *tracedModule) (*hookSet, error) {
	exists, err := kernelSymbols(m.Name, m.builtIn)
	if err != nil {
		return nil, err
	}

	handlers, missing := availableHandlers(m.Module, exists)
	for _, symbol := range missing {
		log.Printf("%s: %s not found in module %s", t.opts.Name, symbol, m.Name)
	}
	if len(handlers) == 0 {
		return nil, nil
	}

	return t.attachHooks(m, handlers, HookKprobe)
}

func (t *Tracer) logHooks(module string, set *hookSet, reason string) {
	functions := make([]string, 0, len(set.handlers))
	for _, h := range set.handlers {
		functions = append(functions, h.Ioctl)
	}

	if set.hookType == HookFentry {
		log.Printf("%s: module %s traced with fentry/fexit: %s", t.opts.Name, module, strings.Join(functions, ", "))
		return
	}

	log.Printf("%s: module %s traced with kprobe/kretprobe: %s (%s)", t.opts.Name, module,
		strings.Join(functions, ", "), reason)
}

func (t *Tracer) balance(m *tracedModule, state moduleState, now time.Time) error {
	if !m.fentry || !state.removable {
		return nil
	}

	want, delay := HookKprobe, idleDelay
	if state.users > m.hooks.pins(t.programsPinModule) {
		want, delay = HookFentry, busyDelay
	}

	if m.hooks.hookType == want {
		m.changedAt = time.Time{}
		return nil
	}
	if m.changedAt.IsZero() {
		m.changedAt = now
	}
	if now.Sub(m.changedAt) < delay {
		return nil
	}
	m.changedAt = now

	set, err := t.attachHooks(m, m.hooks.handlers, want)
	if err != nil {
		return err
	}
	if err = t.setHooks(set); err != nil {
		return errors.Join(err, set.close())
	}

	if t.opts.Debug {
		log.Printf("%s: module %s switched from %s to %s", t.opts.Name, m.Name, m.hooks.hookType, want)
	}
	m.retired, m.retiredAt, m.hooks, m.changedAt = m.hooks, now, set, time.Time{}
	return nil
}

func (t *Tracer) setHooks(set *hookSet) error {
	for _, h := range set.handlers {
		t.settings.Hooks[h.Index] = uint32(set.hookType)
	}

	return t.updateSettings()
}

func (t *Tracer) SetKnownSince(ns uint64) error {
	t.settings.KnownSinceNs = ns
	return t.updateSettings()
}

func (t *Tracer) updateSettings() error {
	if err := t.sharedMap(configMapSuffix).Put(uint32(0), &t.settings); err != nil {
		return fmt.Errorf("failed to update %s settings: %w", t.opts.Name, err)
	}

	return nil
}

func (t *Tracer) detach(m *tracedModule) error {
	var errs []error

	if m.hooks != nil {
		handlers := m.hooks.handlers
		for _, h := range handlers {
			t.settings.Hooks[h.Index] = uint32(HookNone)
		}

		errs = append(errs, t.updateSettings(), m.retired.close(), m.hooks.close(), t.opts.Detached(handlers))
	}

	*m = tracedModule{Module: m.Module}
	return errors.Join(errs...)
}

func (t *Tracer) Handlers() []Handler {
	var handlers []Handler
	for _, m := range t.modules {
		if m.hooks != nil {
			handlers = append(handlers, m.hooks.handlers...)
		}
	}

	return handlers
}

func (t *Tracer) Traced() bool {
	return len(t.Handlers()) > 0
}

func (t *Tracer) ReadEvent() (loader.Event, error) {
	record, err := t.reader.Read()
	if err != nil {
		return loader.Event{}, fmt.Errorf("failed to read %s ring buffer: %w", t.opts.Name, err)
	}

	event, err := loader.DecodeEvent(record.RawSample)
	if err != nil {
		return loader.Event{}, fmt.Errorf("%s: %w", t.opts.Name, err)
	}

	return event, nil
}

func (t *Tracer) counter(key uint32) (uint64, error) {
	total, err := bpfutil.SumPerCPU(t.sharedMap(countersMapSuffix), key)
	if err != nil {
		return 0, fmt.Errorf("read %s counter: %w", t.opts.Name, err)
	}

	return total, nil
}

func (t *Tracer) DroppedEvents() (uint64, error) {
	return t.counter(counterDropped)
}

func (t *Tracer) UnreadableCalls() (uint64, error) {
	return t.counter(counterUnreadable)
}

func (t *Tracer) SkippedEvents() (uint64, error) {
	missed, err := t.counter(counterMissed)
	if err != nil {
		return 0, err
	}

	stats, err := t.objects.ProcessExit.Stats()
	if err != nil {
		return 0, fmt.Errorf("read %s program stats: %w", t.opts.Name, err)
	}

	return missed + stats.RecursionMisses, nil
}

func (t *Tracer) CloseReader() error {
	var err error

	t.closeReaderOnce.Do(func() {
		if t.reader == nil {
			return
		}
		if cerr := t.reader.Close(); cerr != nil {
			err = fmt.Errorf("failed to close %s ring buffer reader: %w", t.opts.Name, cerr)
		}
	})

	return err
}

func (t *Tracer) Close() error {
	var errs []error

	t.closeOnce.Do(func() {
		errs = append(errs, t.CloseReader())

		for _, m := range t.modules {
			errs = append(errs, m.retired.close(), m.hooks.close())
		}

		if t.exitLink != nil {
			if err := t.exitLink.Close(); err != nil {
				errs = append(errs, fmt.Errorf("failed to close process exit hook: %w", err))
			}
		}
	})

	return errors.Join(errs...)
}
