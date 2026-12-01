package main

import (
	"testing"
	"time"
)

func TestRateLimitedLoggerAllow(t *testing.T) {
	r := newRateLimitedLogger(10 * time.Second)
	start := time.Unix(1000, 0)

	if ok, suppressed := r.allow(start); !ok || suppressed != 0 {
		t.Fatalf("first allow() = %v, %d, want true, 0", ok, suppressed)
	}

	for i := 1; i <= 3; i++ {
		if ok, _ := r.allow(start.Add(time.Duration(i) * time.Second)); ok {
			t.Fatalf("allow() %ds after last message = true, want false", i)
		}
	}

	if ok, suppressed := r.allow(start.Add(10 * time.Second)); !ok || suppressed != 3 {
		t.Fatalf("allow() after interval = %v, %d, want true, 3", ok, suppressed)
	}

	if ok, suppressed := r.allow(start.Add(25 * time.Second)); !ok || suppressed != 0 {
		t.Fatalf("allow() after quiet interval = %v, %d, want true, 0", ok, suppressed)
	}
}
