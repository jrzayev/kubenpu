package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
)

const (
	noSeries      = testagent.NoSeries
	unknownDMALog = "DMA size is unknown"
)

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

func readSample(metrics, device string) (sample, error) {
	label := fmt.Sprintf("device=%q", device)

	open, openErr := testagent.SumSeries(metrics, "kubenpu_device_open", label)
	interrupts, interruptsErr := testagent.SumSeries(metrics, "kubenpu_interrupts_total", label)
	dma, dmaErr := testagent.SumSeries(metrics, "kubenpu_dma_mapped_bytes")

	return sample{open: open, interrupts: interrupts, dma: dma}, errors.Join(openErr, interruptsErr, dmaErr)
}

func agentSteps(s *session, cfg config) []testagent.Step {
	raise := func() error { return s.raise(cfg.interrupts) }
	total := func(times int) string { return strconv.Itoa(times * cfg.interrupts) }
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
			Do:   []func() error{s.setNewEventfd, raise},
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

func checkAgent(ctx context.Context, cfg config) error {
	pciID, err := readPciID(cfg.device)
	if err != nil {
		return err
	}

	s := &session{}
	if err = s.setup(cfg); err != nil {
		return err
	}
	if err = s.raise(cfg.interrupts); err != nil {
		return err
	}

	a, err := testagent.Start(ctx, cfg.agent, "KUBENPU_VFIO_PCI_IDS="+pciID)
	if err != nil {
		return err
	}

	stepsErr := a.RunSteps(ctx, agentSteps(s, cfg), func(metrics string) (fmt.Stringer, error) {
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
