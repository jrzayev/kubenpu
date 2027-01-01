package bpfutil

import (
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

const fakeBufferEvents = 100

type fakeRing struct {
	mu       sync.Mutex
	samples  []byte
	endless  bool
	deadline time.Time
	wake     chan struct{}
	flushed  bool
	closed   int
	waits    int
}

func newFakeRing(samples int) *fakeRing {
	return &fakeRing{samples: make([]byte, samples), wake: make(chan struct{}, 1)}
}

func (f *fakeRing) add(samples ...byte) {
	f.mu.Lock()
	f.samples = append(f.samples, samples...)
	f.mu.Unlock()
	f.signal()
}

func (f *fakeRing) signal() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (f *fakeRing) take(record *ringbuf.Record) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case f.closed > 0:
		return true, ringbuf.ErrClosed
	case f.endless:
		*record = ringbuf.Record{RawSample: []byte{0}, Remaining: 1}
		return true, nil
	case len(f.samples) > 0:
		*record = ringbuf.Record{RawSample: append(record.RawSample[:0], f.samples[0]), Remaining: len(f.samples) - 1}
		f.samples = f.samples[1:]
		return true, nil
	case f.flushed:
		f.flushed = false
		return true, ringbuf.ErrFlushed
	case !f.deadline.IsZero():
		return true, os.ErrDeadlineExceeded
	}

	f.waits++
	return false, nil
}

func (f *fakeRing) ReadInto(record *ringbuf.Record) error {
	for {
		if done, err := f.take(record); done {
			return err
		}
		<-f.wake
	}
}

func (f *fakeRing) SetDeadline(deadline time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.deadline = deadline
}

func (f *fakeRing) AvailableBytes() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.samples) * (recordHeaderSize + 1)
}

func (f *fakeRing) BufferSize() int {
	return fakeBufferEvents * (recordHeaderSize + 1)
}

func (f *fakeRing) Flush() error {
	f.mu.Lock()
	f.flushed = true
	f.mu.Unlock()
	f.signal()

	return nil
}

func (f *fakeRing) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.closed++
	return errors.New("close failed")
}

func readEvents(t *testing.T, reader *BatchReader, count int) []byte {
	t.Helper()

	var events []byte
	for range count {
		sample, err := reader.Read()
		if err != nil {
			t.Fatalf("Read() error = %v after %d events", err, len(events))
		}
		events = append(events, sample...)
	}

	return events
}

func TestBatchReaderPause(t *testing.T) {
	tests := []struct {
		name   string
		events int
		want   time.Duration
	}{
		{"one event", 1, batchPause},
		{"small batch", 10, batchPause},
		{"largest batch with a pause", batchBusyEvents, batchPause},
		{"many events", batchBusyEvents + 1, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ring := newFakeRing(tt.events)
				reader := newBatchReader(ring)

				start := time.Now()
				readEvents(t, reader, tt.events)
				if waited := time.Since(start); waited != 0 {
					t.Errorf("first batch read after %s, want no pause", waited)
				}

				ring.add(1, 2)
				readEvents(t, reader, 1)
				if waited := time.Since(start); waited != tt.want {
					t.Errorf("next batch read after %s, want %s", waited, tt.want)
				}
				readEvents(t, reader, 1)
				if waited := time.Since(start); waited != tt.want {
					t.Errorf("rest of the batch read after %s, want %s", waited, tt.want)
				}

				ring.add(3)
				readEvents(t, reader, 1)
				if waited := time.Since(start); waited != tt.want+batchPause {
					t.Errorf("third batch read after %s, want %s", waited, tt.want+batchPause)
				}
			})
		})
	}
}

func TestBatchReaderFastEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ring := newFakeRing(1)
		reader := newBatchReader(ring)
		readEvents(t, reader, 1)

		for _, step := range []struct {
			name     string
			events   int
			min, max time.Duration
		}{
			{"first pause, buffer gets full", fakeBufferEvents, batchPause, batchPause},
			{"shorter pause", fakeBufferEvents / 2, batchPause/2 - time.Millisecond, batchPause / 2},
			{"half of the buffer", 1, batchPause/2 - time.Millisecond, batchPause / 2},
			{"few events", 1, batchPause, batchPause},
		} {
			ring.add(make([]byte, step.events)...)
			start := time.Now()
			readEvents(t, reader, step.events)
			if waited := time.Since(start); waited < step.min || waited > step.max {
				t.Errorf("%s: read after %s, want %s to %s", step.name, waited, step.min, step.max)
			}
		}
	})
}

func TestBatchReaderEmptyBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ring := newFakeRing(1)
		reader := newBatchReader(ring)
		readEvents(t, reader, 1)

		start := time.Now()
		time.AfterFunc(time.Hour, func() { ring.add(7) })
		if got := readEvents(t, reader, 1); got[0] != 7 || time.Since(start) != time.Hour {
			t.Errorf("event %d after %s, want 7 after %s", got[0], time.Since(start), time.Hour)
		}
		if ring.waits != 1 {
			t.Errorf("%d blocking reads in one hour, want 1", ring.waits)
		}
	})
}

func TestBatchReaderClose(t *testing.T) {
	tests := []struct {
		name   string
		before int
		added  []byte
		closed time.Duration
		want   []byte
	}{
		{"before the first read", 0, []byte{1, 2, 3}, 0, []byte{1, 2, 3}},
		{"during a batch", 2, []byte{1, 2, 3}, 0, []byte{1, 2, 3}},
		{"during the pause", 1, []byte{1, 2, 3}, batchPause / 4, []byte{1, 2, 3}},
		{"during the pause, empty buffer", 1, nil, batchPause / 4, nil},
		{"during a blocking read", 1, nil, time.Hour, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ring := newFakeRing(tt.before)
				reader := newBatchReader(ring)
				readEvents(t, reader, tt.before)
				ring.add(tt.added...)

				start := time.Now()
				closed := make(chan error, 1)
				closeReader := func() { closed <- reader.Close() }
				if tt.closed == 0 {
					closeReader()
				} else {
					time.AfterFunc(tt.closed, closeReader)
				}

				var got []byte
				sample, err := reader.Read()
				for ; err == nil; sample, err = reader.Read() {
					got = append(got, sample...)
				}
				if !errors.Is(err, ringbuf.ErrClosed) || !slices.Equal(got, tt.want) {
					t.Errorf("read %v, error %v, want %v, error %v", got, err, tt.want, ringbuf.ErrClosed)
				}
				if cerr := <-closed; cerr == nil || ring.closed != 1 {
					t.Errorf("Close() error = %v, ring closed %d times, want the error of the ring, 1 time", cerr, ring.closed)
				}
				if waited := time.Since(start); waited != tt.closed {
					t.Errorf("closed after %s, want %s", waited, tt.closed)
				}
			})
		})
	}
}

func TestBatchReaderCloseDuringEvents(t *testing.T) {
	ring := newFakeRing(0)
	ring.endless = true
	reader := newBatchReader(ring)
	_ = reader.Close()

	readEvents(t, reader, fakeBufferEvents)
	if _, err := reader.Read(); !errors.Is(err, ringbuf.ErrClosed) {
		t.Errorf("Read() error = %v after a full buffer, want %v", err, ringbuf.ErrClosed)
	}
}
