package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/jrzayev/kubenpu/pkg/discovery"
	"github.com/jrzayev/kubenpu/pkg/hw"
	"github.com/jrzayev/kubenpu/pkg/loader"
	"github.com/spf13/cobra"
)

const (
	minTraceDuration = time.Second
	maxTraceDuration = time.Hour

	drmCommandBase = 0x40
	drmCommandEnd  = 0xa0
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
}

type traceKey struct {
	tgid   uint32
	device string
	vendor string
	nr     uint32
	kind   hw.Kind
}

type traceRow struct {
	PID    uint32
	Comm   string
	Device string
	Vendor string
	Nr     uint32
	Kind   hw.Kind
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

type traceAggregator struct {
	nodes       map[nodeKey]traceDevice
	counts      map[traceKey]uint64
	comms       map[uint32]string
	commOf      func(uint32) string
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
	a.nodes[nodeKey{major: major, minor: minor}] = traceDevice{address: address, vendor: vendor}
}

func (a *traceAggregator) add(e loader.Event) {
	dev, ok := a.nodes[nodeKey{major: uint32(e.Major), minor: e.Minor}]
	if !ok {
		a.unknownNode++
		return
	}

	if _, seen := a.comms[e.TGID]; !seen {
		a.comms[e.TGID] = a.commOf(e.TGID)
	}

	a.counts[traceKey{
		tgid:   e.TGID,
		device: dev.address,
		vendor: dev.vendor,
		nr:     e.Cmd & 0xff,
		kind:   hw.Kind(e.Kind),
	}]++
}

func (a *traceAggregator) rows() []traceRow {
	rows := make([]traceRow, 0, len(a.counts))

	for k, count := range a.counts {
		rows = append(rows, traceRow{
			PID:    k.tgid,
			Comm:   a.comms[k.tgid],
			Device: k.device,
			Vendor: k.vendor,
			Nr:     k.nr,
			Kind:   k.kind,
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
		return rows[i].Nr < rows[j].Nr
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

func ioctlLabel(nr uint32) string {
	label := "0x" + strconv.FormatUint(uint64(nr), 16)
	if nr < drmCommandBase || nr >= drmCommandEnd {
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

func procComm(tgid uint32) string {
	data, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(tgid), 10) + "/comm")
	if err != nil {
		return "?"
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
			r.PID, r.Comm, r.Device, r.Vendor, ioctlLabel(r.Nr), kindLabel(r.Kind), r.Count)
	}
	_ = tw.Flush()

	_, _ = fmt.Fprintln(w)

	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "DEVICE\tVENDOR\tSUBMIT\tALLOC\tWAIT\tUNMAPPED")
	for _, s := range a.summary() {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\n",
			s.Device, s.Vendor, s.Submit, s.Alloc, s.Wait, s.Unmapped)
	}
	_ = tw.Flush()
}

func registerTraceDevices(l *loader.Loader, a *traceAggregator, devices []discovery.Device, all bool) (int, error) {
	registered := 0
	vendorsLoaded := make(map[string]bool)

	for _, d := range devices {
		vendor := hw.GetVendor(d)
		if vendor == nil && !all {
			continue
		}

		var vendorID uint32
		vendorName := "-"
		if vendor != nil {
			vendorName = vendor.Name()
			vendorID = hw.GetVendorID(vendorName)
		}

		for _, n := range d.Nodes {
			if err := l.AddDevice(n.Major, n.Minor, vendorID); err != nil {
				return registered, err
			}
			a.addNode(n.Major, n.Minor, d.PciAddress, vendorName)
		}
		registered++

		if vendor == nil || vendorsLoaded[vendorName] {
			continue
		}

		for nr, kind := range vendor.Ioctls() {
			if err := l.AddIoctl(vendorID, nr, uint8(kind)); err != nil {
				return registered, err
			}
		}
		vendorsLoaded[vendorName] = true
	}

	return registered, nil
}

func newTraceLoader(all, debug bool) (*loader.Loader, error) {
	var (
		l   *loader.Loader
		err error
	)

	if all {
		l, err = loader.NewTraceLoader(debug)
	} else {
		l, err = loader.NewLoader(debug)
	}

	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("%w: trace needs root, or CAP_BPF and CAP_PERFMON", err)
		}
		return nil, err
	}

	return l, nil
}

var traceCmd = &cobra.Command{
	Use:   "trace",
	Short: "Count accelerator ioctls per process for a short time, without Kubernetes",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := validateTraceDuration(traceDuration); err != nil {
			return err
		}

		devices, err := discovery.Discover(discoveryPaths)
		if err != nil {
			return err
		}

		l, err := newTraceLoader(traceAll, traceDebug)
		if err != nil {
			return err
		}
		defer func() {
			_ = l.Close()
		}()

		a := newTraceAggregator(procComm)

		registered, err := registerTraceDevices(l, a, devices, traceAll)
		if err != nil {
			return err
		}

		if registered == 0 {
			if traceAll {
				return errors.New("no DRM or accel devices found")
			}
			return errors.New("no supported devices found, use --all to trace devices without a vendor")
		}

		if err := l.Attach(); err != nil {
			return err
		}

		if err := l.CreateReader(); err != nil {
			return err
		}

		out := cmd.OutOrStdout()
		_, _ = fmt.Fprintf(out, "tracing %d device(s) for %s, press Ctrl+C to stop early\n\n", registered, traceDuration)

		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(sigs)

		timer := time.NewTimer(traceDuration)
		defer timer.Stop()

		go func() {
			select {
			case <-timer.C:
			case <-sigs:
			}
			_ = l.CloseReader()
		}()

		for {
			event, rerr := l.ReadEvent()
			if errors.Is(rerr, ringbuf.ErrClosed) {
				break
			}
			if rerr != nil {
				return rerr
			}
			a.add(event)
		}

		printTrace(out, a, traceDuration)

		dropped, derr := l.DroppedEvents()
		if derr == nil && dropped > 0 {
			_, _ = fmt.Fprintf(out, "\n%d event(s) dropped, ring buffer full\n", dropped)
		}

		return nil
	},
}

func init() {
	traceCmd.Flags().DurationVar(&traceDuration, "duration", 10*time.Second, "how long to trace, between 1s and 1h")
	traceCmd.Flags().BoolVar(&traceAll, "all", false, "also count ioctls kubeNPU does not map, and devices without a vendor")
	traceCmd.Flags().BoolVar(&traceDebug, "debug", false, "print the full verifier log if loading fails")
	rootCmd.AddCommand(traceCmd)
}
