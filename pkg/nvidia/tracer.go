package nvidia

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/modhook"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
)

type Options struct {
	ModulePath string
	Debug      bool
	KprobeOnly bool
	Callers    *loader.Callers
	Changed    func()
	Snapshot   func() ([]openfiles.Holder, error)
}

type sharedObjects struct {
	bpfMaps
	ProcessExit *ebpf.Program `ebpf:"kubenpu_nvidia_process_exit"`
}

type Tracer struct {
	*modhook.Tracer
	objs      sharedObjects
	snapshot  func() ([]openfiles.Holder, error)
	unchecked map[uint64]bpfNvidiaFile
	closeOnce sync.Once
}

func New(opts Options) (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock rlimit: %w", err)
	}

	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load nvidia spec: %w", err)
	}

	t := &Tracer{snapshot: opts.Snapshot}
	loadOptions, err := opts.Callers.LoadOptions(spec, opts.Debug)
	if err != nil {
		return nil, err
	}
	if err = spec.LoadAndAssign(&t.objs, loadOptions); err != nil {
		return nil, fmt.Errorf("failed to load nvidia maps: %w", err)
	}

	t.Tracer, err = modhook.New(modhook.Options{
		Name:       tracerName,
		ModulePath: opts.ModulePath,
		Modules:    modules,
		Debug:      opts.Debug,
		KprobeOnly: opts.KprobeOnly,
		Changed:    opts.Changed,
		Attached:   t.attached,
		Detached:   t.detached,
	}, spec, modhook.Objects{Maps: t.sharedMaps(), ProcessExit: t.objs.ProcessExit})
	if err != nil {
		return nil, errors.Join(err, t.closeObjects())
	}

	return t, nil
}

func (t *Tracer) sharedMaps() map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		"callers":          t.objs.Callers,
		"cgroup_paths":     t.objs.CgroupPaths,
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
	return errors.Join(t.deleteClosed(), t.Tracer.Update(now))
}

func (t *Tracer) attached(module string, handlers []modhook.Handler) error {
	if tracksRelease(handlers) {
		return t.seed()
	}

	for _, h := range handlers {
		if h.Index == handlerRM {
			log.Printf("nvidia: closed files of module %s are not visible, GPU memory is not reported", module)
		}
	}

	return nil
}

func (t *Tracer) detached(handlers []modhook.Handler) error {
	if !tracksRelease(handlers) {
		return nil
	}

	t.unchecked = nil
	return t.clearMemory()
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
