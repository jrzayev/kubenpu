package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func serve(t *testing.T, s *Server, path string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	s.server.Handler.ServeHTTP(rec, req)

	return rec
}

func TestHealthz(t *testing.T) {
	s := NewServer("127.0.0.1:0", nil, prometheus.NewRegistry())

	rec := serve(t, s, "/healthz")
	if rec.Code != http.StatusOK {
		t.Errorf("/healthz status = %d, want %d", rec.Code, http.StatusOK)
	}

	if body := rec.Body.String(); body != "ok" {
		t.Errorf("/healthz body = %q, want %q", body, "ok")
	}
}

func TestReadyz(t *testing.T) {
	tests := []struct {
		name  string
		ready func() bool
		want  int
	}{
		{"nil func", nil, http.StatusServiceUnavailable},
		{"not ready", func() bool { return false }, http.StatusServiceUnavailable},
		{"ready", func() bool { return true }, http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewServer("127.0.0.1:0", tt.ready, prometheus.NewRegistry())

			if rec := serve(t, s, "/readyz"); rec.Code != tt.want {
				t.Errorf("/readyz status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestMetricsEndpoint(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := NewCollector()
	reg.MustRegister(c)
	c.RecordIoctl(Target{
		Container: Container{Namespace: "default", Pod: "pod-a", Name: "app"},
		Device:    "0000:00:02.0",
		Vendor:    "i915",
	}, IoctlCall{Kind: "submit"})

	s := NewServer("127.0.0.1:0", nil, reg)

	rec := serve(t, s, "/metrics")
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want %d", rec.Code, http.StatusOK)
	}

	body := rec.Body.String()
	for _, want := range []string{"kubenpu_ioctl_total", "kubenpu_events_dropped_total"} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics body does not contain %s", want)
		}
	}
}

func TestUnknownPath(t *testing.T) {
	s := NewServer("127.0.0.1:0", nil, prometheus.NewRegistry())

	if rec := serve(t, s, "/unknown"); rec.Code != http.StatusNotFound {
		t.Errorf("/unknown status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestRunShutdown(t *testing.T) {
	s := NewServer("127.0.0.1:0", nil, prometheus.NewRegistry())

	done := make(chan error, 1)
	go func() {
		done <- s.Run()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := s.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run() error = %v, want nil after Shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after Shutdown")
	}
}
