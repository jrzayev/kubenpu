package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
)

const (
	noSeries      = testagent.NoSeries
	unknownDMALog = "DMA size is unknown"
)

var interruptsPattern = regexp.MustCompile(`(?m)^kubenpu_interrupts_total\{.*vector="([^"]*)"`)

type sample struct {
	open       string
	interrupts string
	dma        string
}

func (s sample) String() string {
	return fmt.Sprintf("open=%s interrupts=%s dma=%s", s.open, s.interrupts, s.dma)
}

func readPciID(address string) (string, error) {
	var ids []string

	for _, name := range []string{"vendor", "device"} {
		data, err := os.ReadFile(filepath.Join("/sys/bus/pci/devices", address, name))
		if err != nil {
			return "", fmt.Errorf("read PCI ID: %w", err)
		}
		ids = append(ids, strings.TrimPrefix(strings.TrimSpace(string(data)), "0x"))
	}

	return strings.Join(ids, ":"), nil
}

func readInterrupts(metrics, device string) (string, error) {
	var vectors []string
	for _, match := range interruptsPattern.FindAllStringSubmatch(metrics, -1) {
		vectors = append(vectors, match[1])
	}
	slices.Sort(vectors)

	var counts []string
	for _, vector := range slices.Compact(vectors) {
		count, err := testagent.SumSeries(metrics, "kubenpu_interrupts_total", device, fmt.Sprintf("vector=%q", vector))
		if err != nil {
			return "", err
		}
		if count != noSeries {
			counts = append(counts, vector+":"+count)
		}
	}
	if len(counts) == 0 {
		return noSeries, nil
	}

	return strings.Join(counts, ","), nil
}

func readSample(metrics, device string) (sample, error) {
	label := fmt.Sprintf("device=%q", device)

	open, openErr := testagent.SumSeries(metrics, "kubenpu_device_open", label)
	interrupts, interruptsErr := readInterrupts(metrics, label)
	dma, dmaErr := testagent.SumSeries(metrics, "kubenpu_dma_mapped_bytes")

	return sample{open: open, interrupts: interrupts, dma: dma}, errors.Join(openErr, interruptsErr, dmaErr)
}

func agentSteps(s *session, cfg config) []testagent.Step {
	raise := func() error { return s.raise(0, cfg.interrupts) }
	total := func(times int) string { return "0:" + strconv.Itoa(times*cfg.interrupts) }
	dma := strconv.Itoa(cfg.dmaMiB << 20)

	return []testagent.Step{
		{
			Name: "device was open before the agent",
			Want: sample{open: "1", interrupts: noSeries, dma: noSeries},
		},
		{
			Name: "new interrupts",
			Do:   []func() error{raise},
			Want: sample{open: "1", interrupts: total(1), dma: noSeries},
		},
		{
			Name: "more memory mapped",
			Do:   []func() error{s.mapExtraDMA, raise},
			Want: sample{open: "1", interrupts: total(2), dma: noSeries},
		},
		{
			Name: "interrupts set again",
			Do:   []func() error{s.enableInterrupts, raise},
			Want: sample{open: "1", interrupts: total(3), dma: noSeries},
		},
		{
			Name: "interrupts set again with a new eventfd",
			Do:   []func() error{func() error { return s.setNewEventfds(0) }, raise},
			Want: sample{open: "1", interrupts: total(4), dma: noSeries},
		},
		{
			Name: "interrupts disabled and set again",
			Do:   []func() error{s.disableInterrupts, s.enableInterrupts, raise},
			Want: sample{open: "1", interrupts: total(5), dma: noSeries},
		},
		{
			Name: "device closed",
			Do:   []func() error{s.close},
			Want: sample{open: noSeries, interrupts: total(5), dma: noSeries},
		},
		{
			Name: "device opened again",
			Do:   []func() error{func() error { return s.setup(cfg) }, raise},
			Want: sample{open: "1", interrupts: total(6), dma: dma},
		},
		{
			Name: "device closed again",
			Do:   []func() error{s.close},
			Want: sample{open: noSeries, interrupts: total(6), dma: noSeries},
		},
	}
}

func msixSteps(s *session, cfg config) []testagent.Step {
	raise := func(vector, count int) func() error {
		return func() error { return s.raise(vector, count) }
	}
	use := func(vectors ...int) func() error {
		return func() error { return s.setNewEventfds(vectors...) }
	}
	share := func() error {
		s.eventfds[3] = s.eventfds[1]
		return s.enableInterrupts()
	}

	n := cfg.interrupts
	dma := strconv.Itoa(cfg.dmaMiB << 20)

	return []testagent.Step{
		{
			Name: "MSI-X device was open before the agent",
			Want: sample{open: "1", interrupts: noSeries, dma: noSeries},
		},
		{
			Name: "interrupts on two vectors",
			Do:   []func() error{raise(2, n), raise(7, 1)},
			Want: sample{open: "1", interrupts: fmt.Sprintf("2:%d,7:1", n), dma: noSeries},
		},
		{
			Name: "vectors set again",
			Do:   []func() error{s.enableInterrupts, raise(7, 1)},
			Want: sample{open: "1", interrupts: fmt.Sprintf("2:%d,7:2", n), dma: noSeries},
		},
		{
			Name: "vectors set again with new eventfds",
			Do:   []func() error{use(msixStart...), raise(0, 5), raise(7, 1)},
			Want: sample{open: "1", interrupts: fmt.Sprintf("0:5,2:%d,7:3", n), dma: noSeries},
		},
		{
			Name: "other vectors in use",
			Do:   []func() error{use(1, 7), raise(1, n), raise(7, 1)},
			Want: sample{open: "1", interrupts: fmt.Sprintf("0:5,1:%d,2:%d,7:4", n, n), dma: noSeries},
		},
		{
			Name: "one eventfd for two vectors",
			Do:   []func() error{share, raise(3, 2), raise(1, 1)},
			Want: sample{open: "1", interrupts: fmt.Sprintf("0:5,1:%d,2:%d,3:2,7:4", n+1, n), dma: noSeries},
		},
		{
			Name: "vectors disabled and set again",
			Do:   []func() error{s.disableInterrupts, s.enableInterrupts, raise(3, 4), raise(7, 1)},
			Want: sample{open: "1", interrupts: fmt.Sprintf("0:5,1:%d,2:%d,3:6,7:5", n+1, n), dma: noSeries},
		},
		{
			Name: "MSI-X device closed",
			Do:   []func() error{s.close},
			Want: sample{open: noSeries, interrupts: fmt.Sprintf("0:5,1:%d,2:%d,3:6,7:5", n+1, n), dma: noSeries},
		},
		{
			Name: "MSI-X device opened again",
			Do:   []func() error{func() error { return s.setup(cfg) }, raise(7, 1), raise(3, 1)},
			Want: sample{open: "1", interrupts: fmt.Sprintf("0:5,1:%d,2:%d,3:7,7:6", n+1, n), dma: dma},
		},
		{
			Name: "MSI-X device closed again",
			Do:   []func() error{s.close},
			Want: sample{open: noSeries, interrupts: fmt.Sprintf("0:5,1:%d,2:%d,3:7,7:6", n+1, n), dma: noSeries},
		},
	}
}

func checkAgent(ctx context.Context, cfg config) error {
	pciID, err := readPciID(cfg.device)
	if err != nil {
		return err
	}

	s := &session{}
	if err = s.setup(cfg); err != nil {
		return err
	}
	if err = s.raiseAll(cfg.interrupts); err != nil {
		return err
	}

	a, err := testagent.Start(ctx, cfg.agent, "KUBENPU_VFIO_PCI_IDS="+pciID)
	if err != nil {
		return err
	}

	steps := agentSteps
	if s.msix {
		steps = msixSteps
	}
	stepsErr := a.RunSteps(ctx, steps(s, cfg), func(metrics string) (fmt.Stringer, error) {
		return readSample(metrics, cfg.device)
	})
	if err = a.Stop(); err != nil {
		return errors.Join(stepsErr, err)
	}

	if lines := strings.Count(a.Output(), unknownDMALog); lines != 1 {
		return errors.Join(stepsErr, fmt.Errorf("agent logged the unknown DMA size %d times, want 1", lines))
	}

	return stepsErr
}
