//
// Created by Javid Rzayev on 10.08.26.
//

package loader

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/jrzayev/kubenpu/pkg/bpfutil"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"golang.org/x/sys/unix"
)

var ErrDeviceLimit = errors.New("too many device nodes")

type Loader struct {
	bpfObjects bpfObjects
	entryHook  link.Link
	exitHook   link.Link
	rb         *bpfutil.BatchReader

	closeOnce       sync.Once
	closeReaderOnce sync.Once
}

type Event struct {
	Timestamp  uint64
	CgroupID   uint64
	DurationNs uint64
	AllocBytes uint64
	TGID       uint32
	Cmd        uint32
	Minor      uint32
	Ret        int32
	Major      uint16
	Kind       uint8
	CommHash   uint32
}

type Ioctl struct {
	Nr         uint32
	Kind       uint8
	HasSize    bool
	SizeOffset uint16
}

func NewLoader(callers *Callers, debug bool) (*Loader, error) {
	return newLoader(callers, debug, false)
}

func NewTraceLoader(callers *Callers, debug bool) (*Loader, error) {
	return newLoader(callers, debug, true)
}

func newLoader(callers *Callers, debug, traceAll bool) (*Loader, error) {
	err := CheckKernel()
	if err != nil {
		return nil, err
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock rlimit: %w", err)
	}

	l := &Loader{}

	spec, specErr := loadBpf()
	if specErr != nil {
		return nil, fmt.Errorf("failed to load bpf spec: %w", specErr)
	}

	if traceAll {
		if err := setVariable(spec, bpfVarTraceAll, uint8(1)); err != nil {
			return nil, err
		}
	}

	opts, optsErr := callers.LoadOptions(spec, debug)
	if optsErr != nil {
		return nil, optsErr
	}

	if err := spec.LoadAndAssign(&l.bpfObjects, opts); err != nil {
		var verifierErr *ebpf.VerifierError
		if errors.As(err, &verifierErr) {
			return nil, verifierErr
		}

		return nil, fmt.Errorf("failed to load bpf objects: %w", err)
	}

	return l, nil
}

func (l *Loader) AddDevice(major, minor, vendorID uint32) error {
	key := bpfDeviceKey{
		Major: major,
		Minor: minor,
	}

	err := l.bpfObjects.Devices.Put(&key, &vendorID)
	if errors.Is(err, unix.E2BIG) {
		return fmt.Errorf("%w, the limit is %d", ErrDeviceLimit, l.bpfObjects.Devices.MaxEntries())
	}
	if err != nil {
		return fmt.Errorf("failed to add device: %w", err)
	}

	return nil
}

func (l *Loader) AddIoctl(vendorID uint32, ioctl Ioctl) error {
	key := bpfIoctlKey{
		VendorId: vendorID,
		Nr:       ioctl.Nr,
	}

	desc := bpfIoctlDesc{Kind: ioctl.Kind}
	if ioctl.HasSize {
		desc.HasSize = 1
		desc.SizeOff = ioctl.SizeOffset
	}

	err := l.bpfObjects.Ioctls.Put(&key, &desc)
	if err != nil {
		return fmt.Errorf("failed to add ioctl: %w", err)
	}
	return nil
}

func (l *Loader) AddVendorIoctls(vendorID uint32, vendor hw.Vendor) error {
	offsets := vendor.AllocSizeOffsets()

	for nr, kind := range vendor.Ioctls() {
		offset, hasSize := offsets[nr]

		err := l.AddIoctl(vendorID, Ioctl{
			Nr:         nr,
			Kind:       uint8(kind),
			HasSize:    hasSize,
			SizeOffset: offset,
		})
		if err != nil {
			return err
		}
	}

	return nil
}

func (l *Loader) Attach() error {
	if err := l.detach(); err != nil {
		return err
	}

	exitHook, err := link.AttachTracing(link.TracingOptions{
		Program: l.bpfObjects.KubenpuIoctlExit,
	})
	if err != nil {
		return fmt.Errorf("failed to attach kubenpu_ioctl_exit: %w", err)
	}
	l.exitHook = exitHook

	entryHook, err := link.AttachTracing(link.TracingOptions{
		Program: l.bpfObjects.KubenpuIoctl,
	})
	if err != nil {
		return errors.Join(fmt.Errorf("failed to attach kubenpu_ioctl: %w", err), l.detach())
	}
	l.entryHook = entryHook

	return nil
}

func (l *Loader) detach() error {
	var errs []error

	if l.entryHook != nil {
		if err := l.entryHook.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close entry hook: %w", err))
		}
		l.entryHook = nil
	}

	if l.exitHook != nil {
		if err := l.exitHook.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close exit hook: %w", err))
		}
		l.exitHook = nil
	}

	return errors.Join(errs...)
}

func (l *Loader) CreateReader() error {
	rb, err := bpfutil.NewBatchReader(l.bpfObjects.Events)
	if err != nil {
		return fmt.Errorf("failed to create ring buffer reader: %w", err)
	}

	l.rb = rb
	return nil
}

func (l *Loader) ReadEvent() (Event, error) {
	sample, err := l.rb.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return Event{}, err
		}

		return Event{}, fmt.Errorf("failed to read ring buffer: %w", err)
	}

	return DecodeEvent(sample)
}

func DecodeEvent(sample []byte) (Event, error) {
	if len(sample) < int(unsafe.Sizeof(bpfEvent{})) {
		return Event{}, fmt.Errorf(
			"invalid event size: got %d bytes, want at least %d",
			len(sample),
			unsafe.Sizeof(bpfEvent{}),
		)
	}

	raw := (*bpfEvent)(unsafe.Pointer(&sample[0]))

	return Event{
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
		CommHash:   raw.CommHash,
	}, nil
}

func (l *Loader) CloseReader() error {
	var err error

	l.closeReaderOnce.Do(func() {
		if l.rb == nil {
			return
		}
		if cerr := l.rb.Close(); cerr != nil {
			err = fmt.Errorf("failed to close ring buffer reader: %w", cerr)
		}
	})

	return err
}

func (l *Loader) Close() error {
	var errs []error

	l.closeOnce.Do(func() {
		if err := l.CloseReader(); err != nil {
			errs = append(errs, err)
		}

		if err := l.detach(); err != nil {
			errs = append(errs, err)
		}

		if err := l.bpfObjects.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close bpf objects: %w", err))
		}
	})

	return errors.Join(errs...)
}

func (l *Loader) SkippedEvents() (uint64, error) {
	var total uint64

	for _, program := range []*ebpf.Program{l.bpfObjects.KubenpuIoctl, l.bpfObjects.KubenpuIoctlExit} {
		stats, err := program.Stats()
		if err != nil {
			return 0, fmt.Errorf("read program stats: %w", err)
		}
		total += stats.RecursionMisses
	}

	return total, nil
}

func (l *Loader) DroppedEvents() (uint64, error) {
	total, err := bpfutil.SumPerCPU(l.bpfObjects.Dropped, 0)
	if err != nil {
		return 0, fmt.Errorf("read dropped counter: %w", err)
	}

	return total, nil
}
