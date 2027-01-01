package bpfutil

import (
	"errors"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	batchPause       = 20 * time.Millisecond
	batchBusyEvents  = 1000
	recordHeaderSize = 8
)

type ringReader interface {
	ReadInto(record *ringbuf.Record) error
	SetDeadline(deadline time.Time)
	AvailableBytes() int
	BufferSize() int
	Flush() error
	Close() error
}

type BatchReader struct {
	ring      ringReader
	closing   chan struct{}
	closeOnce sync.Once

	mu       sync.Mutex
	record   ringbuf.Record
	events   int
	paused   bool
	pause    time.Duration
	rest     [][]byte
	closed   bool
	closeErr error
}

func NewBatchReader(events *ebpf.Map) (*BatchReader, error) {
	ring, err := ringbuf.NewReader(events)
	if err != nil {
		return nil, err
	}

	return newBatchReader(ring), nil
}

func newBatchReader(ring ringReader) *BatchReader {
	return &BatchReader{ring: ring, closing: make(chan struct{}), pause: batchPause}
}

func (r *BatchReader) Read() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.paused {
		r.paused = false
		r.wait()
	}

	for {
		select {
		case <-r.closing:
			return r.readRest()
		default:
		}

		err := r.ring.ReadInto(&r.record)
		if errors.Is(err, ringbuf.ErrFlushed) {
			continue
		}
		if err != nil {
			return nil, err
		}

		r.events++
		if r.record.Remaining == 0 {
			r.paused = r.events <= batchBusyEvents
			r.events = 0
		}

		return r.record.RawSample, nil
	}
}

func (r *BatchReader) wait() {
	start := time.Now()
	select {
	case <-time.After(r.pause):
	case <-r.closing:
	}

	halfFull := time.Since(start) * time.Duration(r.ring.BufferSize()/2) / time.Duration(r.ring.AvailableBytes()+1)
	r.pause = min(halfFull, batchPause)
}

func (r *BatchReader) readRest() ([]byte, error) {
	r.finish()
	if len(r.rest) == 0 {
		return nil, ringbuf.ErrClosed
	}

	sample := r.rest[0]
	r.rest = r.rest[1:]

	return sample, nil
}

func (r *BatchReader) finish() {
	if r.closed {
		return
	}
	r.closed = true

	r.ring.SetDeadline(time.Now())
	for size := 0; size < r.ring.BufferSize(); {
		var record ringbuf.Record
		if err := r.ring.ReadInto(&record); err != nil {
			break
		}
		size += recordHeaderSize + len(record.RawSample)
		r.rest = append(r.rest, record.RawSample)
	}
	r.closeErr = r.ring.Close()
}

func (r *BatchReader) Close() error {
	r.closeOnce.Do(func() {
		close(r.closing)
		_ = r.ring.Flush()
	})

	r.mu.Lock()
	defer r.mu.Unlock()
	r.finish()

	return r.closeErr
}
