package nvidia

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"golang.org/x/sys/unix"
)

const (
	PollInterval = 500 * time.Millisecond

	handoverDelay = 1200 * time.Millisecond
	idleDelay     = 2 * time.Second
	busyDelay     = 5 * time.Second
	retryDelay    = 30 * time.Second
)

const (
	counterDropped = iota
	counterUnreadable
	counterMissed
)

type Options struct {
	ModulePath string
	Debug      bool
	Changed    func()
	Snapshot   func() ([]openfiles.Holder, error)
}

type sharedObjects struct {
	bpfMaps
	ProcessExit *ebpf.Program `ebpf:"kubenpu_nvidia_process_exit"`
}

type tracedModule struct {
	module
	id        uint64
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
	objs     sharedObjects
	exitLink link.Link
	reader   *ringbuf.Reader
	modules  []*tracedModule
	settings bpfNvidiaSettings

	programsPinModule bool

	closeOnce       sync.Once
	closeReaderOnce sync.Once
}

func New(opts Options) (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock rlimit: %w", err)
	}

	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load nvidia spec: %w", err)
	}

	pinned, err := programsPinModule()
	if err != nil {
		return nil, err
	}

	t := &Tracer{opts: opts, spec: spec, programsPinModule: pinned}
	for _, m := range modules {
		t.modules = append(t.modules, &tracedModule{module: m})
	}

	collection := collectionOptions(opts.Debug)
	if err = spec.LoadAndAssign(&t.objs, &collection); err != nil {
		return nil, fmt.Errorf("failed to load nvidia maps: %w", err)
	}

	if t.reader, err = ringbuf.NewReader(t.objs.NvidiaEvents); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to create nvidia ring buffer reader: %w", err), t.Close())
	}

	t.exitLink, err = link.AttachTracing(link.TracingOptions{Program: t.objs.ProcessExit})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to attach process exit hook: %w", err), t.Close())
	}

	return t, nil
}

func collectionOptions(debug bool) ebpf.CollectionOptions {
	if !debug {
		return ebpf.CollectionOptions{}
	}

	return ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{
			LogLevel:     ebpf.LogLevelInstruction,
			LogSizeStart: 64 * 1024,
		},
	}
}

func (t *Tracer) sharedMaps() map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		"nvidia_calls":     t.objs.NvidiaCalls,
		"nvidia_clients":   t.objs.NvidiaClients,
		"nvidia_config":    t.objs.NvidiaConfig,
		"nvidia_counters":  t.objs.NvidiaCounters,
		"nvidia_events":    t.objs.NvidiaEvents,
		"nvidia_files":     t.objs.NvidiaFiles,
		"nvidia_objects":   t.objs.NvidiaObjects,
		"nvidia_processes": t.objs.NvidiaProcesses,
	}
}

func (t *Tracer) Update(now time.Time) error {
	var errs []error

	for _, m := range t.modules {
		err := t.updateModule(m, now)
		if err == nil || err.Error() == m.lastError {
			continue
		}

		m.lastError = err.Error()
		errs = append(errs, fmt.Errorf("module %s: %w", m.name, err))
	}

	return errors.Join(errs...)
}

func (t *Tracer) updateModule(m *tracedModule, now time.Time) error {
	state, err := readModule(t.opts.ModulePath, m.name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if m.id != 0 && m.id != state.id {
		err = t.detach(m)
		t.opts.Changed()
		log.Printf("nvidia: module %s unloaded", m.name)
		if err != nil {
			return err
		}
	}

	switch {
	case state.id == 0:
		return nil
	case m.id == 0:
		m.id = state.id
		t.opts.Changed()
		return t.attach(m, now)
	case m.hooks == nil:
		if m.retryAt.IsZero() || now.Before(m.retryAt) {
			return nil
		}
		return t.attach(m, now)
	case m.retired != nil:
		pins := m.hooks.pins(t.programsPinModule) + m.retired.pins(t.programsPinModule)
		if state.users > pins && now.Sub(m.retiredAt) < handoverDelay {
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
		log.Printf("nvidia: module %s is not traced, module %s is already traced", m.name, other)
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
		log.Printf("nvidia: module %s is not traced", m.name)
		return nil
	}

	m.hooks = set
	m.fentry = set.hookType == HookFentry
	m.changedAt = time.Time{}
	if err = t.setHooks(set); err != nil {
		return err
	}
	if set.tracksRelease() {
		err = t.seed()
	}
	logHooks(m.name, set, reason)

	return err
}

func (t *Tracer) conflict(m *tracedModule) string {
	for _, other := range t.modules {
		if other == m || other.hooks == nil {
			continue
		}

		for _, h := range m.handlers {
			if t.settings.Hooks[h.index] != uint32(HookNone) {
				return other.name
			}
		}
	}

	return ""
}

func (t *Tracer) attachFentry(m *tracedModule) (*hookSet, string, error) {
	if !hasModuleBTF(m.name) {
		return nil, "no module BTF", nil
	}

	exists, err := moduleBTFSymbols(m.name)
	if err != nil {
		return nil, "", err
	}

	handlers, missing := availableHandlers(m.module, exists)
	if len(missing) > 0 {
		return nil, strings.Join(missing, ", ") + " not found in module BTF", nil
	}

	set, err := t.attachHooks(handlers, HookFentry)
	if errors.Is(err, ebpf.ErrNotSupported) {
		return nil, "fentry not available, a module needs CAP_SYS_ADMIN", nil
	}

	return set, "", err
}

func (t *Tracer) attachKprobe(m *tracedModule) (*hookSet, error) {
	exists, err := moduleSymbols(m.name)
	if err != nil {
		return nil, err
	}

	handlers, missing := availableHandlers(m.module, exists)
	for _, symbol := range missing {
		log.Printf("nvidia: %s not found in module %s", symbol, m.name)
	}
	if len(handlers) == 0 {
		return nil, nil
	}

	return t.attachHooks(handlers, HookKprobe)
}

func logHooks(name string, set *hookSet, reason string) {
	functions := make([]string, 0, len(set.handlers))
	for _, h := range set.handlers {
		functions = append(functions, h.ioctl)
		if h.index == handlerRM && h.release == "" {
			log.Printf("nvidia: closed files of module %s are not visible, GPU memory is not reported", name)
		}
	}

	if set.hookType == HookFentry {
		log.Printf("nvidia: module %s traced with fentry/fexit: %s", name, strings.Join(functions, ", "))
		return
	}

	log.Printf("nvidia: module %s traced with kprobe/kretprobe: %s (%s)", name, strings.Join(functions, ", "), reason)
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

	set, err := t.attachHooks(m.hooks.handlers, want)
	if err != nil {
		return err
	}
	if err = t.setHooks(set); err != nil {
		return errors.Join(err, set.close())
	}

	if t.opts.Debug {
		log.Printf("nvidia: module %s switched from %s to %s", m.name, m.hooks.hookType, want)
	}
	m.retired, m.retiredAt, m.hooks, m.changedAt = m.hooks, now, set, time.Time{}
	return nil
}

func (t *Tracer) setHooks(set *hookSet) error {
	for _, h := range set.handlers {
		t.settings.Hooks[h.index] = uint32(set.hookType)
	}

	return t.updateSettings()
}

func (t *Tracer) updateSettings() error {
	if err := t.objs.NvidiaConfig.Put(uint32(0), &t.settings); err != nil {
		return fmt.Errorf("failed to update nvidia settings: %w", err)
	}

	return nil
}

func (t *Tracer) detach(m *tracedModule) error {
	var errs []error

	if m.hooks != nil {
		tracked := m.hooks.tracksRelease()
		for _, h := range m.hooks.handlers {
			t.settings.Hooks[h.index] = uint32(HookNone)
		}

		errs = append(errs, t.updateSettings(), m.retired.close(), m.hooks.close())
		if tracked {
			errs = append(errs, t.clearMemory())
		}
	}

	*m = tracedModule{module: m.module}
	return errors.Join(errs...)
}

func (t *Tracer) Traced() bool {
	for _, m := range t.modules {
		if m.hooks != nil {
			return true
		}
	}

	return false
}

func (t *Tracer) ReadEvent() (loader.Event, error) {
	record, err := t.reader.Read()
	if err != nil {
		return loader.Event{}, fmt.Errorf("failed to read nvidia ring buffer: %w", err)
	}

	return decodeEvent(record.RawSample)
}

func decodeEvent(sample []byte) (loader.Event, error) {
	size := int(unsafe.Sizeof(bpfEvent{}))
	if len(sample) < size {
		return loader.Event{}, fmt.Errorf("invalid nvidia event size: got %d bytes, want at least %d", len(sample), size)
	}

	raw := (*bpfEvent)(unsafe.Pointer(&sample[0]))

	return loader.Event{
		Timestamp:  raw.Timestamp,
		CgroupID:   raw.CgroupId,
		DurationNs: raw.DurationNs,
		AllocBytes: raw.AllocBytes,
		TGID:       raw.Tgid,
		Cmd:        raw.Cmd,
		Minor:      raw.Minor,
		Ret:        raw.Ret,
		Major:      raw.Major,
		Kind:       raw.Kind,
	}, nil
}

func (t *Tracer) counter(key uint32) (uint64, error) {
	var perCPU []uint64

	if err := t.objs.NvidiaCounters.Lookup(&key, &perCPU); err != nil {
		return 0, fmt.Errorf("read nvidia counter: %w", err)
	}

	var total uint64
	for _, v := range perCPU {
		total += v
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

	stats, err := t.objs.ProcessExit.Stats()
	if err != nil {
		return 0, fmt.Errorf("read nvidia program stats: %w", err)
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
			err = fmt.Errorf("failed to close nvidia ring buffer reader: %w", cerr)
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

		if t.objs.ProcessExit != nil {
			errs = append(errs, t.objs.ProcessExit.Close())
		}
		errs = append(errs, t.objs.Close())
	})

	return errors.Join(errs...)
}

func clockNs(clock int32) (uint64, error) {
	var now unix.Timespec

	if err := unix.ClockGettime(clock, &now); err != nil {
		return 0, fmt.Errorf("failed to read clock %d: %w", clock, err)
	}

	ns := now.Nano()
	if ns < 0 {
		return 0, fmt.Errorf("clock %d is negative", clock)
	}

	return uint64(ns), nil
}
