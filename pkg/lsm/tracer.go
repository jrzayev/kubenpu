package lsm

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	ActiveFile = "/sys/kernel/security/lsm"

	lsmName = "bpf"
)

var ErrNotActive = errors.New("bpf is not an active LSM, add bpf to the lsm= boot parameter")

type Event struct {
	CgroupID    uint64
	PodCgroupID uint64
	TGID        uint32
	Major       uint32
	Minor       uint32
	Known       bool
}

type Tracer struct {
	objs bpfObjects
	hook link.Link
	rb   *ringbuf.Reader

	closeOnce       sync.Once
	closeReaderOnce sync.Once
}

func CheckActive(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read active LSMs: %w", err)
	}

	active := strings.TrimSpace(string(data))
	if !slices.Contains(strings.Split(active, ","), lsmName) {
		return fmt.Errorf("%w: active LSMs %q", ErrNotActive, active)
	}

	return nil
}

func New(policy Policy, debug bool) (*Tracer, error) {
	if !policy.Active() {
		return nil, errors.New("LSM policy is off")
	}

	if err := CheckActive(ActiveFile); err != nil {
		return nil, err
	}

	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load lsm spec: %w", err)
	}

	if err = configure(spec, policy); err != nil {
		return nil, err
	}

	t := &Tracer{}
	if err = spec.LoadAndAssign(&t.objs, collectionOptions(debug)); err != nil {
		return nil, fmt.Errorf("failed to load lsm program: %w", err)
	}

	rb, err := ringbuf.NewReader(t.objs.AccessEvents)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to create access ring buffer reader: %w", err), t.Close())
	}
	t.rb = rb

	return t, nil
}

func configure(spec *ebpf.CollectionSpec, policy Policy) error {
	enforce := uint8(0)
	if policy.Mode() == ModeEnforce {
		enforce = 1
	}

	values := map[string]uint8{
		bpfVarEnforce:        enforce,
		bpfVarUnknownVerdict: verdict(policy.AllowsUnknown()),
	}

	for name, value := range values {
		v, ok := spec.Variables[name]
		if !ok {
			return fmt.Errorf("%s variable not found in lsm spec", name)
		}

		if err := v.Set(value); err != nil {
			return fmt.Errorf("failed to set %s: %w", name, err)
		}
	}

	return nil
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

func verdict(allowed bool) uint8 {
	if allowed {
		return uint8(bpfAccessVerdictACCESS_ALLOW)
	}

	return uint8(bpfAccessVerdictACCESS_DENY)
}

func (t *Tracer) AddDevice(major, minor uint32) error {
	key := bpfDeviceKey{Major: major, Minor: minor}
	if err := t.objs.Devices.Put(&key, uint8(1)); err != nil {
		return fmt.Errorf("failed to add lsm device %d:%d: %w", major, minor, err)
	}

	return nil
}

func (t *Tracer) DeleteDevice(major, minor uint32) error {
	key := bpfDeviceKey{Major: major, Minor: minor}
	if err := t.objs.Devices.Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("failed to delete lsm device %d:%d: %w", major, minor, err)
	}

	return nil
}

func (t *Tracer) SetKubepods(cgroupID uint64) error {
	if err := t.objs.Kubepods.Put(cgroupID, uint8(1)); err != nil {
		return fmt.Errorf("failed to add kubepods cgroup %d: %w", cgroupID, err)
	}

	return nil
}

func (t *Tracer) DeleteKubepods(cgroupID uint64) error {
	if err := t.objs.Kubepods.Delete(cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("failed to delete kubepods cgroup %d: %w", cgroupID, err)
	}

	return nil
}

func (t *Tracer) SetPod(cgroupID uint64, allowed bool) error {
	if err := t.objs.Pods.Put(cgroupID, verdict(allowed)); err != nil {
		return fmt.Errorf("failed to add pod cgroup %d: %w", cgroupID, err)
	}

	return nil
}

func (t *Tracer) DeletePod(cgroupID uint64) error {
	if err := t.objs.Pods.Delete(cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("failed to delete pod cgroup %d: %w", cgroupID, err)
	}

	return nil
}

func (t *Tracer) Attach() error {
	if t.hook != nil {
		return errors.New("lsm program is already attached")
	}

	hook, err := link.AttachLSM(link.LSMOptions{Program: t.objs.KubenpuFileOpen})
	if err != nil {
		return fmt.Errorf("failed to attach kubenpu_file_open: %w", err)
	}
	t.hook = hook

	return nil
}

func (t *Tracer) ReadEvent() (Event, error) {
	record, err := t.rb.Read()
	if err != nil {
		return Event{}, fmt.Errorf("failed to read access ring buffer: %w", err)
	}

	return decodeEvent(record.RawSample)
}

func decodeEvent(sample []byte) (Event, error) {
	if len(sample) < int(unsafe.Sizeof(bpfAccessEvent{})) {
		return Event{}, fmt.Errorf(
			"invalid access event size: got %d bytes, want at least %d",
			len(sample),
			unsafe.Sizeof(bpfAccessEvent{}),
		)
	}

	raw := (*bpfAccessEvent)(unsafe.Pointer(&sample[0]))

	return Event{
		CgroupID:    raw.CgroupId,
		PodCgroupID: raw.PodCgroupId,
		TGID:        raw.Tgid,
		Major:       raw.Major,
		Minor:       raw.Minor,
		Known:       raw.Known != 0,
	}, nil
}

func (t *Tracer) DroppedEvents() (uint64, error) {
	var perCPU []uint64

	key := uint32(0)
	if err := t.objs.AccessDropped.Lookup(&key, &perCPU); err != nil {
		return 0, fmt.Errorf("read dropped access counter: %w", err)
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
			err = fmt.Errorf("failed to close access ring buffer reader: %w", cerr)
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
				errs = append(errs, fmt.Errorf("failed to close lsm hook: %w", err))
			}
		}

		if err := t.objs.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close lsm bpf objects: %w", err))
		}
	})

	return errors.Join(errs...)
}
