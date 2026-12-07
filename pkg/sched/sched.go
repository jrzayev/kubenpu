package sched

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const (
	stateFile  = "/sys/kernel/sched_ext/state"
	MaxHintTTL = time.Hour
	MaxNode    = 63
)

var ErrClosed = errors.New("sched_ext scheduler is closed")

var statNames = map[bpfSchedStat]string{
	bpfSchedStatSCHED_STAT_HINT_IDLE:    "hint_idle",
	bpfSchedStatSCHED_STAT_HINT_SPILL:   "hint_spill",
	bpfSchedStatSCHED_STAT_HINT_QUEUED:  "hint_queued",
	bpfSchedStatSCHED_STAT_DIRECT:       "direct",
	bpfSchedStatSCHED_STAT_QUEUED:       "queued",
	bpfSchedStatSCHED_STAT_STEAL:        "steal",
	bpfSchedStatSCHED_STAT_HINT_MIGRATE: "hint_migrate",
}

type Options struct {
	HintTTL time.Duration
	Debug   bool
}

type ExitInfo struct {
	Kind     int32
	ExitCode int64
	Reason   string
	Message  string
}

type Scheduler struct {
	mu      sync.RWMutex
	objs    bpfObjects
	ops     link.Link
	hint    link.Link
	enabled bool
	closed  bool
}

func CheckKernel() error {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("kernel BTF is not available: %w", err)
	}

	var ops *btf.Struct
	if err = spec.TypeByName("sched_ext_ops", &ops); err != nil {
		return errors.New("sched_ext is not supported; required kernel config: CONFIG_SCHED_CLASS_EXT=y")
	}

	var fn *btf.Func
	if err = spec.TypeByName("scx_bpf_pick_idle_cpu_node", &fn); err != nil {
		return errors.New("sched_ext per-node idle tracking is not supported; required kernel version: 6.15+")
	}

	data, err := os.ReadFile(stateFile)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", stateFile, err)
	}

	if state := strings.TrimSpace(string(data)); state != "disabled" {
		return fmt.Errorf("another sched_ext scheduler is active: state %q", state)
	}

	return nil
}

func New(opts Options) (*Scheduler, error) {
	if opts.HintTTL <= 0 || opts.HintTTL > MaxHintTTL {
		return nil, fmt.Errorf("hint TTL must be in (0, %s], got %s", MaxHintTTL, opts.HintTTL)
	}

	if err := CheckKernel(); err != nil {
		return nil, err
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock rlimit: %w", err)
	}

	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load sched_ext spec: %w", err)
	}

	ttl, ok := spec.Variables["hint_ttl_ns"]
	if !ok {
		return nil, errors.New("hint_ttl_ns variable not found in sched_ext spec")
	}

	if err := ttl.Set(opts.HintTTL.Nanoseconds()); err != nil {
		return nil, fmt.Errorf("failed to set hint TTL: %w", err)
	}

	var copts *ebpf.CollectionOptions
	if opts.Debug {
		copts = &ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogLevel:     ebpf.LogLevelInstruction,
				LogSizeStart: 64 * 1024,
			},
		}
	}

	s := &Scheduler{}
	if err := spec.LoadAndAssign(&s.objs, copts); err != nil {
		var verifierErr *ebpf.VerifierError
		if errors.As(err, &verifierErr) {
			return nil, verifierErr
		}

		return nil, fmt.Errorf("failed to load sched_ext objects: %w", err)
	}

	return s, nil
}

func (s *Scheduler) AddDevice(major, minor, vendorID uint32, node int) error {
	if node < 0 || node > MaxNode {
		return fmt.Errorf("invalid NUMA node %d for device %d:%d", node, major, minor)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrClosed
	}

	key := bpfDeviceKey{Major: major, Minor: minor}
	value := bpfSchedDevice{VendorId: vendorID, Node: int32(node)}
	if err := s.objs.SchedDevices.Put(&key, &value); err != nil {
		return fmt.Errorf("failed to add sched_ext device: %w", err)
	}

	return nil
}

func (s *Scheduler) AddIoctl(vendorID, nr uint32, kind uint8) error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrClosed
	}

	key := bpfIoctlKey{VendorId: vendorID, Nr: nr}
	if err := s.objs.SchedIoctls.Put(&key, &kind); err != nil {
		return fmt.Errorf("failed to add sched_ext ioctl: %w", err)
	}

	return nil
}

func (s *Scheduler) Attach() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}

	if s.ops != nil {
		return errors.New("sched_ext scheduler is already attached")
	}

	hint, err := link.AttachTracing(link.TracingOptions{
		Program: s.objs.KubenpuHint,
	})
	if err != nil {
		return fmt.Errorf("failed to attach kubenpu_hint: %w", err)
	}

	ops, err := link.AttachStructOps(link.StructOpsOptions{
		Map: s.objs.KubenpuOps,
	})
	if err != nil {
		if cerr := hint.Close(); cerr != nil {
			log.Printf("sched_ext: failed to detach kubenpu_hint: %v", cerr)
		}
		return fmt.Errorf("failed to attach sched_ext ops: %w", err)
	}

	s.hint = hint
	s.ops = ops
	s.enabled = true
	return nil
}

func (s *Scheduler) Enabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.enabled && !s.closed
}

func (s *Scheduler) Exited() (ExitInfo, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ExitInfo{}, false, ErrClosed
	}

	var raw bpfSchedExitInfo
	if err := s.objs.Uei.Get(&raw); err != nil {
		return ExitInfo{}, false, fmt.Errorf("failed to read sched_ext exit info: %w", err)
	}

	if raw.Kind == 0 {
		return ExitInfo{}, false, nil
	}

	return ExitInfo{
		Kind:     raw.Kind,
		ExitCode: raw.ExitCode,
		Reason:   unix.ByteSliceToString(raw.Reason[:]),
		Message:  unix.ByteSliceToString(raw.Msg[:]),
	}, true, nil
}

func (s *Scheduler) Stats() (map[string]uint64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrClosed
	}

	stats := make(map[string]uint64, len(statNames))
	for idx, name := range statNames {
		key := uint32(idx)

		var perCPU []uint64
		if err := s.objs.SchedStats.Lookup(&key, &perCPU); err != nil {
			return nil, fmt.Errorf("failed to read sched_ext stat %s: %w", name, err)
		}

		var total uint64
		for _, v := range perCPU {
			total += v
		}
		stats[name] = total
	}

	return stats, nil
}

func (s *Scheduler) Watch(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		info, exited, err := s.Exited()
		if errors.Is(err, ErrClosed) {
			return
		}

		if err != nil {
			log.Printf("sched_ext: %v", err)
			continue
		}

		if !exited {
			continue
		}

		log.Printf("sched_ext: scheduler exited: kind=%d code=%#x reason=%q message=%q",
			info.Kind, info.ExitCode, info.Reason, info.Message)

		if err := s.Close(); err != nil {
			log.Printf("sched_ext: %v", err)
		}
		return
	}
}

func (s *Scheduler) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	s.closed = true
	s.enabled = false

	var errs []error

	if s.ops != nil {
		if err := s.ops.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to detach sched_ext ops: %w", err))
		}
	}

	if s.hint != nil {
		if err := s.hint.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to detach kubenpu_hint: %w", err))
		}
	}

	if err := s.objs.Close(); err != nil {
		errs = append(errs, fmt.Errorf("failed to close sched_ext objects: %w", err))
	}

	return errors.Join(errs...)
}
