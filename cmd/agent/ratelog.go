package main

import (
	"log"
	"sync"
	"time"
)

const errorLogInterval = 10 * time.Second

type rateLimitedLogger struct {
	mu         sync.Mutex
	interval   time.Duration
	last       time.Time
	suppressed uint64
}

func newRateLimitedLogger(interval time.Duration) *rateLimitedLogger {
	return &rateLimitedLogger{interval: interval}
}

func (r *rateLimitedLogger) allow(now time.Time) (bool, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.last.IsZero() && now.Sub(r.last) < r.interval {
		r.suppressed++
		return false, 0
	}

	suppressed := r.suppressed
	r.last = now
	r.suppressed = 0
	return true, suppressed
}

func (r *rateLimitedLogger) Print(err error) {
	ok, suppressed := r.allow(time.Now())
	if !ok {
		return
	}

	if suppressed > 0 {
		log.Printf("%v (%d more errors suppressed)", err, suppressed)
		return
	}

	log.Print(err)
}
