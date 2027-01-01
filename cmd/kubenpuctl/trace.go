package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/jrzayev/kubenpu/pkg/modhook"
	"github.com/jrzayev/kubenpu/pkg/vfio"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

const (
	minTraceDuration = time.Second
	maxTraceDuration = time.Hour

	traceQueueSize = 4096

	drmCommandBase = 0x40
	drmCommandEnd  = 0xa0

	unknownComm = "?"
)

var (
	traceDuration time.Duration
	traceAll      bool
	traceDebug    bool
)

type nodeKey struct {
	major uint32
	minor uint32
}

type traceDevice struct {
	address string
	vendor  string
	drm     bool
}

type deviceTracer interface {
	AddDevice(major, minor, vendorID uint32) error
	AddVendorIoctls(vendorID uint32, vendor hw.Vendor) error
}

type traceKey struct {
	tgid   uint32
	device string
	vendor string
	nr     uint32
	kind   hw.Kind
	drm    bool
}

type traceRow struct {
	PID    uint32
	Comm   string
	Device string
	Vendor string
	Nr     uint32
	Kind   hw.Kind
	Drm    bool
	Count  uint64
}

type deviceSummary struct {
	Device   string
	Vendor   string
	Submit   uint64
	Alloc    uint64
	Wait     uint64
	Unmapped uint64
}

type memorySize struct {
	bytes uint64
	known bool
	held  bool
}

type processMemory[K comparable] map[K]memorySize

type traceAggregator struct {
	nodes       map[nodeKey]traceDevice
	counts      map[traceKey]uint64
	comms       map[uint32]string
	commOf      func(uint32) string
	callerOf    func(cgroupID uint64, tgid uint32) (comm, unit string, ok bool)
	unknownNode uint64
}

func newTraceAggregator(commOf func(uint32) string) *traceAggregator {
	return &traceAggregator{
		nodes:  make(map[nodeKey]traceDevice),
		counts: make(map[traceKey]uint64),
		comms:  make(map[uint32]string),
		commOf: commOf,
	}
}

func (a *traceAggregator) addNode(major, minor uint32, address, vendor string) {
	a.nodes[nodeKey{major: major, minor: minor}] = traceDevice{
		address: address,
		vendor:  vendor,
		drm:     major == driMajor || major == accelMajor,
	}
}

func (a *traceAggregator) comm(tgid uint32) string {
	if _, seen := a.comms[tgid]; !seen {
		a.comms[tgid] = a.commOf(tgid)
	}

	return a.comms[tgid]
}

func (a *traceAggregator) add(e loader.Event) {
	dev, ok := a.nodes[nodeKey{major: uint32(e.Major), minor: e.Minor}]
	if !ok {
		a.unknownNode++
		return
	}

	if a.comm(e.TGID) == unknownComm && a.callerOf != nil {
		if comm, _, found := a.callerOf(e.CgroupID, e.TGID); found {
			a.comms[e.TGID] = strings.TrimSpace(comm)
		}
	}

	nr := e.Cmd & 0xff
	if dev.address == discovery.NvidiaUvm {
		nr = e.Cmd
	}

	a.counts[traceKey{
		tgid:   e.TGID,
		device: dev.address,
		vendor: dev.vendor,
		nr:     nr,
		kind:   hw.Kind(e.Kind),
		drm:    dev.drm,
	}]++
}

func (a *traceAggregator) rows() []traceRow {
	rows := make([]traceRow, 0, len(a.counts))

	for k, count := range a.counts {
		rows = append(rows, traceRow{
			PID:    k.tgid,
			Comm:   a.comm(k.tgid),
			Device: k.device,
			Vendor: k.vendor,
			Nr:     k.nr,
			Kind:   k.kind,
			Drm:    k.drm,
			Count:  count,
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		if rows[i].PID != rows[j].PID {
			return rows[i].PID < rows[j].PID
		}
		if rows[i].Device != rows[j].Device {
			return rows[i].Device < rows[j].Device
		}
		if rows[i].Nr != rows[j].Nr {
			return rows[i].Nr < rows[j].Nr
		}
		if rows[i].Kind != rows[j].Kind {
			return rows[i].Kind < rows[j].Kind
		}
		return !rows[i].Drm && rows[j].Drm
	})

	return rows
}

func (a *traceAggregator) summary() []deviceSummary {
	byDevice := make(map[string]*deviceSummary)

	for k, count := range a.counts {
		s, ok := byDevice[k.device]
		if !ok {
			s = &deviceSummary{Device: k.device, Vendor: k.vendor}
			byDevice[k.device] = s
		}

		switch k.kind {
		case hw.KindSubmit:
			s.Submit += count
		case hw.KindAlloc:
			s.Alloc += count
		case hw.KindWait:
			s.Wait += count
		default:
			s.Unmapped += count
		}
	}

	result := make([]deviceSummary, 0, len(byDevice))
	for _, s := range byDevice {
		result = append(result, *s)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Device < result[j].Device
	})

	return result
}

func (m memorySize) String() string {
	if !m.known || (m.bytes == 0 && !m.held) {
		return "unknown"
	}

	return strconv.FormatUint(m.bytes, 10)
}

func (p processMemory[K]) update(current map[K]memorySize) {
	for process, size := range p {
		size.held = false
		p[process] = size
	}

	for process, size := range current {
		if size.known {
			size.bytes = max(size.bytes, p[process].bytes)
		}
		size.held = true
		p[process] = size
	}
}

func ioctlLabel(nr uint32, drm bool) string {
	label := "0x" + strconv.FormatUint(uint64(nr), 16)
	if drm && (nr < drmCommandBase || nr >= drmCommandEnd) {
		label += " (core)"
	}
	return label
}

func kindLabel(k hw.Kind) string {
	if k == hw.KindUnknown {
		return "-"
	}
	return k.String()
}

func countLabel(s deviceSummary, kind hw.Kind, count uint64) string {
	if s.Vendor == nvidiaVendor || s.Device == discovery.Kfd && kind == hw.KindSubmit {
		return "-"
	}
	return strconv.FormatUint(count, 10)
}

func procComm(tgid uint32) string {
	data, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(tgid), 10) + "/comm")
	if err != nil {
		return unknownComm
	}
	return strings.TrimSpace(string(data))
}

func validateTraceDuration(d time.Duration) error {
	if d < minTraceDuration || d > maxTraceDuration {
		return fmt.Errorf("--duration must be between %s and %s, got %s", minTraceDuration, maxTraceDuration, d)
	}
	return nil
}

func printTrace(w io.Writer, a *traceAggregator, duration time.Duration) {
	rows := a.rows()
	if len(rows) == 0 {
		_, _ = fmt.Fprintf(w, "no ioctls captured in %s, run a workload on the device while trace is running\n", duration)
		return
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PID\tCOMM\tDEVICE\tVENDOR\tIOCTL\tKIND\tCOUNT")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%d\n",
			r.PID, r.Comm, r.Device, r.Vendor, ioctlLabel(r.Nr, r.Drm), kindLabel(r.Kind), r.Count)
	}
	_ = tw.Flush()

	_, _ = fmt.Fprintln(w)

	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "DEVICE\tVENDOR\tSUBMIT\tALLOC\tWAIT\tUNMAPPED")
	for _, s := range a.summary() {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%d\n",
			s.Device, s.Vendor, countLabel(s, hw.KindSubmit, s.Submit), s.Alloc, countLabel(s, hw.KindWait, s.Wait), s.Unmapped)
	}
	_ = tw.Flush()
}

func drmTraceDevices(devices []discovery.Device, all bool) []discovery.Device {
	return slices.DeleteFunc(slices.Clone(devices), func(d discovery.Device) bool {
		if d.IsNvidia() {
			return !all || !slices.ContainsFunc(d.Nodes, func(n discovery.Node) bool { return n.Major == driMajor })
		}
		return d.IsVfio() || (!all && hw.GetVendor(d) == nil)
	})
}

func registerTraceDevices(l deviceTracer, a *traceAggregator, devices []discovery.Device) error {
	vendorsLoaded := make(map[string]bool)

	for _, d := range devices {
		vendor := hw.GetVendor(d)

		var vendorID uint32
		vendorName := "-"
		if vendor != nil {
			vendorName = vendor.Name()
			vendorID = hw.GetVendorID(vendorName)
		}

		for _, n := range d.Nodes {
			err := l.AddDevice(n.Major, n.Minor, vendorID)
			if errors.Is(err, loader.ErrDeviceLimit) {
				log.Printf("%s is not traced: %v", n.Path, err)
				continue
			}
			if err != nil {
				return err
			}
			a.addNode(n.Major, n.Minor, d.PciAddress, vendorName)
		}

		if vendor == nil || vendorsLoaded[vendorName] {
			continue
		}

		if err := l.AddVendorIoctls(vendorID, vendor); err != nil {
			return err
		}
		vendorsLoaded[vendorName] = true
	}

	return nil
}

func startLoader(a *traceAggregator, callers *loader.Callers, devices []discovery.Device,
	all, debug bool) (*loader.Loader, error) {
	newLoader := loader.NewLoader
	if all {
		newLoader = loader.NewTraceLoader
	}

	l, err := newLoader(callers, debug)
	if err != nil {
		return nil, err
	}

	if err = registerTraceDevices(l, a, devices); err == nil {
		err = l.Attach()
	}
	if err == nil {
		err = l.CreateReader()
	}
	if err != nil {
		return nil, errors.Join(err, l.Close())
	}

	return l, nil
}

type traceSession struct {
	calls   *traceAggregator
	callers *loader.Callers
	loader  *loader.Loader
	nvidia  *nvidiaTrace
	kfd     *kfdTrace
	vfio    *vfioTrace
}

func (s *traceSession) keepCallers() error {
	if s.callers != nil {
		return nil
	}

	callers, err := loader.NewCallers()
	if err != nil {
		return err
	}
	s.callers, s.calls.callerOf = callers, callers.Lookup

	return nil
}

func (s *traceSession) start(errOut io.Writer, devices []discovery.Device, all, debug bool) (int, error) {
	groups := []struct {
		name    string
		devices []discovery.Device
		modules func() []string
		start   func(devices []discovery.Device) error
	}{
		{"DRM and accel", drmTraceDevices(devices, all), drmHookModules, func(devices []discovery.Device) (err error) {
			if err = s.keepCallers(); err == nil {
				s.loader, err = startLoader(s.calls, s.callers, devices, all, debug)
			}
			return err
		}},
		{"NVIDIA", nvidiaTraceDevices(devices), nil, func([]discovery.Device) (err error) {
			if err = s.keepCallers(); err == nil {
				s.nvidia, err = startNvidiaTrace(s.calls, s.callers, debug)
			}
			return err
		}},
		{"AMD compute", kfdDevices(discoveryPaths), nil, func([]discovery.Device) (err error) {
			if err = s.keepCallers(); err == nil {
				s.kfd, err = startKfdTrace(s.calls, s.callers, amdgpuAddresses(devices), debug)
			}
			return err
		}},
		{"VFIO", vfioTraceDevices(devices), vfioHookModules, func(devices []discovery.Device) (err error) {
			s.vfio, err = startVfioTrace(s.calls, devices, debug)
			return err
		}},
	}

	traced := make(map[string]struct{})
	var errs []error

	for _, group := range groups {
		if len(group.devices) == 0 {
			continue
		}

		if err := group.start(group.devices); err != nil {
			var modules []string
			if group.modules != nil && needsSysAdmin(err) {
				modules = group.modules()
			}
			errs = append(errs, fmt.Errorf("%s devices are not traced: %w", group.name, addPrivileges(err, modules)))
			continue
		}

		for _, d := range group.devices {
			traced[d.PciAddress] = struct{}{}
		}
	}

	switch {
	case len(traced) > 0:
		for _, err := range errs {
			_, _ = fmt.Fprintln(errOut, "Warning:", err)
		}
		return len(traced), nil
	case len(errs) > 0:
		return 0, errors.Join(errs...)
	case all:
		return 0, errors.New("no DRM, accel, NVIDIA, AMD compute or VFIO devices found")
	}

	return 0, errors.New("no supported devices found, use --all to trace devices without a vendor")
}

func needsSysAdmin(err error) bool {
	if !errors.Is(err, os.ErrPermission) && !errors.Is(err, ebpf.ErrNotSupported) {
		return false
	}

	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData

	return unix.Capget(&header, &data[0]) == nil && data[0].Effective&(1<<unix.CAP_SYS_ADMIN) == 0
}

func hookModules(pattern string, hooks ...string) []string {
	sources, err := btfSources(pattern)
	if err != nil {
		return nil
	}
	_, modules := findHooks(hooks, sources)

	return modules
}

func drmHookModules() []string {
	return hookModules("drm", "drm_ioctl")
}

func vfioHookModules() []string {
	hooks, err := vfio.Hooks()
	if err != nil {
		return nil
	}

	return hookModules(vfioModules, hooks...)
}

func addPrivileges(err error, modules []string) error {
	var needs []string

	if errors.Is(err, os.ErrPermission) {
		needs = append(needs, "root, or CAP_BPF and CAP_PERFMON")
	}
	if len(modules) > 0 {
		needs = append(needs, "CAP_SYS_ADMIN for kernel module(s) "+strings.Join(modules, ", "))
	}
	if len(needs) == 0 {
		return err
	}

	return fmt.Errorf("%w: trace needs %s", err, strings.Join(needs, ", and "))
}

func (s *traceSession) run(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()

	events := make(chan loader.Event, traceQueueSize)
	failed := make(chan error, 4)

	var readers sync.WaitGroup
	read := func(readEvent func() (loader.Event, error)) {
		readers.Go(func() {
			for {
				event, err := readEvent()
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				if err != nil {
					failed <- err
					stop()
					return
				}
				events <- event
			}
		})
	}

	if s.loader != nil {
		read(s.loader.ReadEvent)
	}
	if s.nvidia != nil {
		read(s.nvidia.tracer.ReadEvent)
	}
	if s.kfd != nil {
		read(s.kfd.tracer.ReadEvent)
	}
	readers.Go(func() {
		<-ctx.Done()
		s.closeReaders()
	})
	go func() {
		readers.Wait()
		close(events)
	}()

	ticker := time.NewTicker(modhook.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case event, ok := <-events:
			if ok {
				s.calls.add(event)
				continue
			}

			select {
			case err := <-failed:
				return err
			default:
				return s.readUsage()
			}
		case <-ticker.C:
			if err := s.readUsage(); err != nil {
				failed <- err
				ticker.Stop()
				stop()
			}
		}
	}
}

func (s *traceSession) readUsage() error {
	if s.nvidia != nil {
		if err := s.nvidia.read(time.Now()); err != nil {
			return err
		}
	}

	if s.kfd != nil {
		if err := s.kfd.read(time.Now()); err != nil {
			return err
		}
	}

	if s.vfio != nil {
		return s.vfio.read()
	}

	return nil
}

func (s *traceSession) closeReaders() {
	if s.loader != nil {
		_ = s.loader.CloseReader()
	}
	if s.nvidia != nil {
		_ = s.nvidia.tracer.CloseReader()
	}
	if s.kfd != nil {
		_ = s.kfd.tracer.CloseReader()
	}
}

func (s *traceSession) close() {
	if s.vfio != nil {
		_ = s.vfio.tracer.Close()
	}
	if s.kfd != nil {
		_ = s.kfd.tracer.Close()
	}
	if s.nvidia != nil {
		_ = s.nvidia.tracer.Close()
	}
	if s.loader != nil {
		_ = s.loader.Close()
	}
	_ = s.callers.Close()
}

func (s *traceSession) print(w io.Writer, duration time.Duration) {
	var tables []func()

	if s.loader != nil || s.nvidia != nil || s.kfd != nil {
		tables = append(tables, func() { printTrace(w, s.calls, duration) })
	}
	if s.nvidia != nil {
		if rows := s.nvidia.rows(); len(rows) > 0 {
			tables = append(tables, func() { printGPUMemory(w, rows) })
		}
	}
	if s.kfd != nil {
		if rows := s.kfd.rows(); len(rows) > 0 {
			tables = append(tables, func() { printKfdUsage(w, rows) })
		}
	}
	if s.vfio != nil {
		tables = append(tables, func() { printVfio(w, s.vfio.rows(), duration) })
		if channels := s.vfio.channels(); len(channels) > 0 {
			tables = append(tables, func() { printVfioChannels(w, channels) })
		}
	}

	for i, table := range tables {
		if i > 0 {
			_, _ = fmt.Fprintln(w)
		}
		table()
	}

	if s.loader != nil {
		printLost(w, "event(s) dropped, ring buffer full", s.loader.DroppedEvents)
	}
	if s.nvidia != nil {
		printLost(w, "NVIDIA event(s) lost", s.nvidia.tracer.DroppedEvents, s.nvidia.tracer.SkippedEvents)
	}
	if s.kfd != nil {
		printLost(w, "AMD compute event(s) lost", s.kfd.tracer.DroppedEvents, s.kfd.tracer.SkippedEvents)
	}
	if s.vfio != nil {
		printLost(w, "VFIO event(s) lost", s.vfio.tracer.DroppedEvents, s.vfio.tracer.SkippedEvents)
	}
	if s.calls.unknownNode > 0 {
		_, _ = fmt.Fprintf(w, "\n%d call(s) of unknown devices not shown\n", s.calls.unknownNode)
	}
}

func printLost(w io.Writer, text string, counters ...func() (uint64, error)) {
	var total uint64

	for _, counter := range counters {
		count, err := counter()
		if err != nil {
			log.Printf("Failed to count lost events: %v", err)
			continue
		}
		total += count
	}

	if total > 0 {
		_, _ = fmt.Fprintf(w, "\n%d %s\n", total, text)
	}
}

var traceCmd = &cobra.Command{
	Use:   "trace",
	Short: "Show what each process does with accelerators for a short time, without Kubernetes",
	Long: `trace counts the ioctls of DRM, accel, NVIDIA and AMD compute devices per process.
It also shows the GPU memory of processes that use an NVIDIA GPU, the GPU memory
and the busy compute units of processes that use /dev/kfd of an AMD GPU, and for
VFIO devices which process uses the device, its interrupts and its DMA size.

The interrupts are also shown per channel, the number in vfio-msix[N]. What a
channel means depends on the device and its driver.

Memory is read every 500ms, the largest size is shown. It is unknown when the
process opened the device before trace started, or ended too fast to be read. For
/dev/kfd the kernel also knows the memory of older processes. Busy compute units
are a sample, the largest one is shown. Work started on an AMD GPU makes no driver
call, so it is not in the list of calls.

trace needs root, or CAP_BPF and CAP_PERFMON. When drm or vfio are kernel modules,
it also needs CAP_SYS_ADMIN. It can run next to the kubeNPU agent.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := validateTraceDuration(traceDuration); err != nil {
			return err
		}

		devices, err := discoverDevices()
		if err != nil {
			return err
		}

		s := &traceSession{calls: newTraceAggregator(procComm)}
		defer s.close()

		traced, err := s.start(cmd.ErrOrStderr(), devices, traceAll, traceDebug)
		if err != nil {
			return err
		}

		out := cmd.OutOrStdout()
		_, _ = fmt.Fprintf(out, "tracing %d device(s) for %s, press Ctrl+C to stop early\n\n", traced, traceDuration)

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		ctx, cancel := context.WithTimeout(ctx, traceDuration)
		defer cancel()

		if err = s.run(ctx); err != nil {
			return err
		}
		s.print(out, traceDuration)

		return nil
	},
}

func init() {
	traceCmd.Flags().DurationVar(&traceDuration, "duration", 10*time.Second, "how long to trace, between 1s and 1h")
	traceCmd.Flags().BoolVar(&traceAll, "all", false, "also count ioctls kubeNPU does not map, and devices without a vendor")
	traceCmd.Flags().BoolVar(&traceDebug, "debug", false, "print the full verifier log if loading fails")
	rootCmd.AddCommand(traceCmd)
}
