package jobtrace

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	ivpuJobTracepoint       = "job"
	i915RequestTracepoint   = "i915_request_add"
	fenceGroup              = "dma_fence"
	fenceInitTracepoint     = "dma_fence_init"
	fenceSignaledTracepoint = "dma_fence_signaled"
)

type Event struct {
	CgroupID   uint64
	DurationNs uint64
	Major      uint32
	Minor      uint32
	TGID       uint32
}

type hook struct {
	group      string
	tracepoint string
	program    *ebpf.Program
}

type Tracer struct {
	objs     io.Closer
	dropped  *ebpf.Map
	programs []*ebpf.Program
	links    []link.Link
	rb       *ringbuf.Reader

	closeOnce       sync.Once
	closeReaderOnce sync.Once
}

func NewIvpu(minor uint32, debug bool) (*Tracer, error) {
	t, err := newIvpuJob(debug)
	if errors.Is(err, os.ErrNotExist) {
		return newIvpuFence(minor, debug)
	}

	return t, err
}

func newIvpuJob(debug bool) (*Tracer, error) {
	objs := &ivpuObjects{}
	if err := loadIvpuObjects(objs, collectionOptions(debug)); err != nil {
		return nil, fmt.Errorf("failed to load ivpu job tracer: %w", err)
	}

	return newTracer(objs, objs.JobEvents, objs.JobsDropped, []hook{
		{tracepoint: ivpuJobTracepoint, program: objs.KubenpuIvpuJob},
	})
}

func newIvpuFence(minor uint32, debug bool) (*Tracer, error) {
	spec, err := loadIvpuFence()
	if err != nil {
		return nil, fmt.Errorf("failed to load ivpu fence spec: %w", err)
	}

	v, ok := spec.Variables[ivpuFenceVarNpuMinor]
	if !ok {
		return nil, errors.New("npu_minor variable not found in bpf spec")
	}

	if err = v.Set(minor); err != nil {
		return nil, fmt.Errorf("failed to set npu_minor: %w", err)
	}

	objs := &ivpuFenceObjects{}
	if err = spec.LoadAndAssign(objs, collectionOptions(debug)); err != nil {
		return nil, fmt.Errorf("failed to load ivpu fence tracer: %w", err)
	}

	return newTracer(objs, objs.JobEvents, objs.JobsDropped, []hook{
		{group: fenceGroup, tracepoint: fenceSignaledTracepoint, program: objs.KubenpuIvpuFenceSignaled},
		{group: fenceGroup, tracepoint: fenceInitTracepoint, program: objs.KubenpuIvpuFenceInit},
	})
}

func NewI915(_ uint32, debug bool) (*Tracer, error) {
	objs := &i915Objects{}
	if err := loadI915Objects(objs, collectionOptions(debug)); err != nil {
		return nil, fmt.Errorf("failed to load i915 job tracer: %w", err)
	}

	return newTracer(objs, objs.JobEvents, objs.JobsDropped, []hook{
		{tracepoint: fenceSignaledTracepoint, program: objs.KubenpuI915FenceSignaled},
		{tracepoint: i915RequestTracepoint, program: objs.KubenpuI915RequestAdd},
	})
}

func collectionOptions(debug bool) *ebpf.CollectionOptions {
	if !debug {
		return nil
	}

	return &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{
			LogLevel:     ebpf.LogLevelInstruction,
			LogSizeStart: 64 * 1024,
		},
	}
}

func newTracer(objs io.Closer, events, dropped *ebpf.Map, hooks []hook) (*Tracer, error) {
	t := &Tracer{objs: objs, dropped: dropped}

	rb, err := ringbuf.NewReader(events)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to create job ring buffer reader: %w", err), t.Close())
	}
	t.rb = rb

	for _, h := range hooks {
		l, lerr := attachHook(h)
		if lerr != nil {
			return nil, errors.Join(fmt.Errorf("failed to attach to tracepoint %s: %w", h.tracepoint, lerr), t.Close())
		}

		t.links = append(t.links, l)
		t.programs = append(t.programs, h.program)
	}

	return t, nil
}

func attachHook(h hook) (link.Link, error) {
	if h.group != "" {
		return link.Tracepoint(h.group, h.tracepoint, h.program, nil)
	}

	return link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    h.tracepoint,
		Program: h.program,
	})
}

func (t *Tracer) ReadEvent() (Event, error) {
	record, err := t.rb.Read()
	if err != nil {
		return Event{}, fmt.Errorf("failed to read job ring buffer: %w", err)
	}

	if len(record.RawSample) < int(unsafe.Sizeof(ivpuJobEvent{})) {
		return Event{}, fmt.Errorf(
			"invalid job event size: got %d bytes, want at least %d",
			len(record.RawSample),
			unsafe.Sizeof(ivpuJobEvent{}),
		)
	}

	raw := (*ivpuJobEvent)(unsafe.Pointer(&record.RawSample[0]))

	return Event{
		CgroupID:   raw.CgroupId,
		DurationNs: raw.DurationNs,
		Major:      raw.Major,
		Minor:      raw.Minor,
		TGID:       raw.Tgid,
	}, nil
}

func (t *Tracer) SkippedEvents() (uint64, error) {
	var total uint64

	for _, program := range t.programs {
		stats, err := program.Stats()
		if err != nil {
			return 0, fmt.Errorf("read job program stats: %w", err)
		}
		total += stats.RecursionMisses
	}

	return total, nil
}

func (t *Tracer) DroppedEvents() (uint64, error) {
	var perCPU []uint64

	key := uint32(0)
	if err := t.dropped.Lookup(&key, &perCPU); err != nil {
		return 0, fmt.Errorf("read dropped job counter: %w", err)
	}

	var total uint64
	for _, v := range perCPU {
		total += v
	}

	return total, nil
}

func (t *Tracer) CloseReader() error {
	var err error

	t.closeReaderOnce.Do(func() {
		if t.rb == nil {
			return
		}
		if cerr := t.rb.Close(); cerr != nil {
			err = fmt.Errorf("failed to close job ring buffer reader: %w", cerr)
		}
	})

	return err
}

func (t *Tracer) Close() error {
	var errs []error

	t.closeOnce.Do(func() {
		if err := t.CloseReader(); err != nil {
			errs = append(errs, err)
		}

		for _, l := range t.links {
			if err := l.Close(); err != nil {
				errs = append(errs, fmt.Errorf("failed to close job hook: %w", err))
			}
		}

		if t.objs != nil {
			if err := t.objs.Close(); err != nil {
				errs = append(errs, fmt.Errorf("failed to close job bpf objects: %w", err))
			}
		}
	})

	return errors.Join(errs...)
}
