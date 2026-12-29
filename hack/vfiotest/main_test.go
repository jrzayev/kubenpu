package main

import (
	"testing"
	"time"
	"unsafe"
)

func TestValidate(t *testing.T) {
	valid := config{device: "0000:00:03.0", interrupts: 10, dmaMiB: 4, hold: time.Second, agent: "agent"}

	tests := []struct {
		name    string
		change  func(*config)
		wantErr bool
	}{
		{"valid", func(*config) {}, false},
		{"long domain", func(c *config) { c.device = "10000:e1:00.0" }, false},
		{"cdev without dma", func(c *config) { c.cdev, c.dmaMiB, c.agent = true, 0, "" }, false},
		{"no interrupts and no dma", func(c *config) { c.interrupts, c.dmaMiB, c.agent = 0, 0, "" }, false},
		{"empty device", func(c *config) { c.device = "" }, true},
		{"path as device", func(c *config) { c.device = "../0000:00:03.0" }, true},
		{"negative interrupts", func(c *config) { c.interrupts = -1 }, true},
		{"too many interrupts", func(c *config) { c.interrupts = maxInterrupts + 1 }, true},
		{"negative dma", func(c *config) { c.dmaMiB = -1 }, true},
		{"too much dma", func(c *config) { c.dmaMiB = maxDMAMiB + 1 }, true},
		{"negative hold", func(c *config) { c.hold = -time.Second }, true},
		{"cdev with dma", func(c *config) { c.cdev, c.agent = true, "" }, true},
		{"agent with cdev", func(c *config) { c.cdev, c.dmaMiB = true, 0 }, true},
		{"agent without interrupts", func(c *config) { c.interrupts = 0 }, true},
		{"agent without dma", func(c *config) { c.dmaMiB = 0 }, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid
			tt.change(&cfg)

			if err := cfg.validate(); (err != nil) != tt.wantErr {
				t.Errorf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestArgumentSizes(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"dma_map", unsafe.Sizeof(dmaMap{}), 32},
		{"dma_unmap", unsafe.Sizeof(dmaUnmap{}), 24},
		{"region_info", unsafe.Sizeof(regionInfo{}), 32},
		{"irq_set", unsafe.Sizeof(irqSet{}), 52},
		{"bind_iommufd", unsafe.Sizeof(bindIommufd{}), 16},
	}

	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("sizeof(%s) = %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}

func TestReadSample(t *testing.T) {
	const metrics = `# TYPE kubenpu_device_open gauge
kubenpu_device_open{container="a",device="0000:00:03.0",vendor="vfio"} 1
kubenpu_device_open{container="b",device="0000:00:03.0",vendor="vfio"} 2
kubenpu_device_open{container="b",device="0000:00:04.0",vendor="vfio"} 4
kubenpu_device_open_at_start{container="a",device="0000:00:03.0",vendor="vfio"} 8
kubenpu_interrupts_total{container="a",device="0000:00:03.0",vector="0",vendor="vfio"} 1.2345678e+07
kubenpu_interrupts_total{container="a",device="0000:00:03.0",vector="37",vendor="vfio"} 3
kubenpu_interrupts_total{container="b",device="0000:00:03.0",vector="37",vendor="vfio"} 1
kubenpu_interrupts_total{container="b",device="0000:00:03.0",vector="unknown",vendor="vfio"} 5
kubenpu_interrupts_total{container="b",device="0000:00:04.0",vector="2",vendor="vfio"} 9
kubenpu_dma_mapped_bytes{container="a",vendor="vfio"} 1.048576e+06
go_goroutines 7
`

	got, err := readSample(metrics, "0000:00:03.0")
	if err != nil {
		t.Fatalf("readSample() error = %v", err)
	}
	if want := (sample{open: "3", interrupts: "0:12345678,37:4,unknown:5", dma: "1048576"}); got != want {
		t.Errorf("readSample() = %v, want %v", got, want)
	}

	got, err = readSample("go_goroutines 7\n", "0000:00:03.0")
	if want := (sample{open: noSeries, interrupts: noSeries, dma: noSeries}); err != nil || got != want {
		t.Errorf("readSample() without series = %v, %v, want %v, nil", got, err, want)
	}

	if _, err = readSample(`kubenpu_dma_mapped_bytes{vendor="vfio"} x`, ""); err == nil {
		t.Error("readSample() with an invalid value error = nil, want error")
	}
}
