package ivpujob

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

const tracepointName = "job"

type Event struct {
	CgroupID   uint64
	DurationNs uint64
	Major      uint32
	Minor      uint32
}

type Tracer struct {
	objs bpfObjects
	hook link.Link
	rb   *ringbuf.Reader

	closeOnce       sync.Once
	closeReaderOnce sync.Once
}

func New(debug bool) (*Tracer, error) {
	var opts *ebpf.CollectionOptions
	if debug {
		opts = &ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogLevel:     ebpf.LogLevelInstruction,
				LogSizeStart: 64 * 1024,
			},
		}
	}

	t := &Tracer{}
	if err := loadBpfObjects(&t.objs, opts); err != nil {
		return nil, fmt.Errorf("failed to load ivpu job tracer: %w", err)
	}

	rb, err := ringbuf.NewReader(t.objs.JobEvents)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to create job ring buffer reader: %w", err), t.Close())
	}
	t.rb = rb

	hook, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    tracepointName,
		Program: t.objs.KubenpuIvpuJob,
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to attach to tracepoint %s: %w", tracepointName, err), t.Close())
	}
	t.hook = hook

	return t, nil
}

func (t *Tracer) ReadEvent() (Event, error) {
	record, err := t.rb.Read()
	if err != nil {
		return Event{}, fmt.Errorf("failed to read job ring buffer: %w", err)
	}

	if len(record.RawSample) < int(unsafe.Sizeof(bpfJobEvent{})) {
		return Event{}, fmt.Errorf(
			"invalid job event size: got %d bytes, want at least %d",
			len(record.RawSample),
			unsafe.Sizeof(bpfJobEvent{}),
		)
	}

	raw := (*bpfJobEvent)(unsafe.Pointer(&record.RawSample[0]))

	return Event{
		CgroupID:   raw.CgroupId,
		DurationNs: raw.DurationNs,
		Major:      raw.Major,
		Minor:      raw.Minor,
	}, nil
}

func (t *Tracer) SkippedEvents() (uint64, error) {
	stats, err := t.objs.KubenpuIvpuJob.Stats()
	if err != nil {
		return 0, fmt.Errorf("read job program stats: %w", err)
	}

	return stats.RecursionMisses, nil
}

func (t *Tracer) DroppedEvents() (uint64, error) {
	var perCPU []uint64

	key := uint32(0)
	if err := t.objs.JobsDropped.Lookup(&key, &perCPU); err != nil {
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

		if t.hook != nil {
			if err := t.hook.Close(); err != nil {
				errs = append(errs, fmt.Errorf("failed to close job hook: %w", err))
			}
		}

		if err := t.objs.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close job bpf objects: %w", err))
		}
	})

	return errors.Join(errs...)
}
