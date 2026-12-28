package main

import (
	"syscall"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	valid := config{dev: "/dev/dri/renderD128", workers: 1, duration: time.Second}

	tests := []struct {
		name    string
		change  func(*config)
		wantErr bool
	}{
		{"valid", func(*config) {}, false},
		{"with rate", func(c *config) { c.rate = 1000 }, false},
		{"empty dev", func(c *config) { c.dev = "" }, true},
		{"zero workers", func(c *config) { c.workers = 0 }, true},
		{"negative workers", func(c *config) { c.workers = -1 }, true},
		{"zero duration", func(c *config) { c.duration = 0 }, true},
		{"negative duration", func(c *config) { c.duration = -time.Second }, true},
		{"negative rate", func(c *config) { c.rate = -1 }, true},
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

func TestResultLine(t *testing.T) {
	tests := []struct {
		name    string
		workers int
		elapsed time.Duration
		calls   uint64
		errs    uint64
		want    string
	}{
		{"round numbers", 4, 10 * time.Second, 1000000, 0, "workers 4, 10.0s: 1000000 calls, 100000 calls/s, errors 0"},
		{"errors", 1, 2500 * time.Millisecond, 10, 3, "workers 1, 2.5s: 10 calls, 4 calls/s, errors 3"},
		{"no time", 1, 0, 0, 0, "workers 1, 0.0s: 0 calls, 0 calls/s, errors 0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resultLine(tt.workers, tt.elapsed, tt.calls, tt.errs); got != tt.want {
				t.Errorf("resultLine() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestErrnoName(t *testing.T) {
	if got := errnoName(syscall.EINVAL); got != "EINVAL" {
		t.Errorf("errnoName() = %q, want EINVAL", got)
	}

	if got := errnoName(syscall.Errno(4000)); got != "errno 4000" {
		t.Errorf("errnoName() = %q, want errno 4000", got)
	}
}
