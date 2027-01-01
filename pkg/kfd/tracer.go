package kfd

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/modhook"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"golang.org/x/sys/unix"
)

const (
	tracerName = "kfd"

	waitHandover = time.Minute
)

var modules = []modhook.Module{{
	Name:     "amdgpu",
	Handlers: []modhook.Handler{{Ioctl: "kfd_ioctl", Program: "kubenpu_kfd"}},
}}

type Options struct {
	Path       string
	ModulePath string
	Debug      bool
	KprobeOnly bool
	Callers    *loader.Callers
	Changed    func()
	Snapshot   func() ([]openfiles.Holder, error)
}

type sharedObjects struct {
	bpfMaps
	ProcessExit *ebpf.Program `ebpf:"kubenpu_kfd_process_exit"`
}

type Tracer struct {
	*modhook.Tracer
	objs      sharedObjects
	owners    *owners
	snapshot  func() ([]openfiles.Holder, error)
	closeOnce sync.Once
}

func DriverLoaded(path string) bool {
	_, err := os.Stat(filepath.Join(path, "dev"))
	return err == nil
}

func ReadStatus(modulePath string) ([]modhook.Status, error) {
	return modhook.ReadStatus(modulePath, tracerName, modules)
}

func New(opts Options) (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock rlimit: %w", err)
	}

	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load kfd spec: %w", err)
	}

	t := &Tracer{snapshot: opts.Snapshot}
	t.owners = newOwners(opts.Path, t.process)
	loadOptions, err := opts.Callers.LoadOptions(spec, opts.Debug)
	if err != nil {
		return nil, err
	}
	if err = spec.LoadAndAssign(&t.objs, loadOptions); err != nil {
		return nil, fmt.Errorf("failed to load kfd maps: %w", err)
	}

	t.Tracer, err = modhook.New(modhook.Options{
		Name:       tracerName,
		ModulePath: opts.ModulePath,
		Modules:    modules,
		Debug:      opts.Debug,
		KprobeOnly: opts.KprobeOnly,
		Handover:   waitHandover,
		Changed:    opts.Changed,
		Attached:   func(string, []modhook.Handler) error { return t.addOlderProcesses() },
		Detached:   func([]modhook.Handler) error { return nil },
	}, spec, modhook.Objects{Maps: t.sharedMaps(), ProcessExit: t.objs.ProcessExit})
	if err != nil {
		return nil, errors.Join(err, t.closeObjects())
	}

	return t, nil
}

func (t *Tracer) sharedMaps() map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		"callers":       t.objs.Callers,
		"cgroup_paths":  t.objs.CgroupPaths,
		"kfd_calls":     t.objs.KfdCalls,
		"kfd_config":    t.objs.KfdConfig,
		"kfd_counters":  t.objs.KfdCounters,
		"kfd_events":    t.objs.KfdEvents,
		"kfd_processes": t.objs.KfdProcesses,
	}
}

func (t *Tracer) process(tgid uint32) (identity, bool, error) {
	var process bpfKfdProcess

	err := t.objs.KfdProcesses.Lookup(&tgid, &process)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return identity{}, false, nil
	}
	if err != nil {
		return identity{}, false, fmt.Errorf("failed to read kfd process %d: %w", tgid, err)
	}

	return identity{startNs: process.StartNs, cgroupID: process.CgroupId}, true, nil
}

func (t *Tracer) addOlderProcesses() error {
	before, err := t.owners.inodes()
	if err != nil {
		return err
	}

	holders, err := t.snapshot()
	if err != nil {
		log.Printf("kfd: processes that opened the device before the hooks are known only after their next call: %v", err)
		return nil
	}

	after, err := t.owners.inodes()
	if err != nil {
		return err
	}

	for _, holder := range holders {
		if inode, ok := before[holder.TGID]; ok && after[holder.TGID] == inode {
			t.owners.set(holder.TGID, inode, holder.CgroupID)
		}
	}

	return nil
}

func (t *Tracer) Processes() ([]Process, error) {
	now, err := modhook.ClockNs(unix.CLOCK_BOOTTIME)
	if err != nil {
		return nil, err
	}

	return t.owners.read(now)
}

func (t *Tracer) Close() error {
	var errs []error

	t.closeOnce.Do(func() {
		if t.Tracer != nil {
			errs = append(errs, t.Tracer.Close())
		}
		errs = append(errs, t.closeObjects())
	})

	return errors.Join(errs...)
}

func (t *Tracer) closeObjects() error {
	var err error
	if t.objs.ProcessExit != nil {
		err = t.objs.ProcessExit.Close()
	}

	return errors.Join(err, t.objs.Close())
}
