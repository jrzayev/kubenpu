package testagent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

type total string

func (t total) String() string {
	return string(t)
}

func TestSumSeries(t *testing.T) {
	const metrics = `# TYPE calls_total counter
calls_total{device="a",kind="alloc"} 1.5e+06
calls_total{device="a",kind="wait"} 2
calls_total{device="b",kind="alloc"} 4
calls_total_other{device="a"} 8
invalid{device="a"} x
`

	tests := []struct {
		name    string
		labels  []string
		want    string
		wantErr bool
	}{
		{"calls_total", nil, "1500006", false},
		{"calls_total", []string{`device="a"`}, "1500002", false},
		{"calls_total", []string{`device="a"`, `kind="wait"`}, "2", false},
		{"calls_total", []string{`device="c"`}, NoSeries, false},
		{"calls", nil, NoSeries, false},
		{"invalid", nil, "", true},
	}

	for _, tt := range tests {
		got, err := SumSeries(metrics, tt.name, tt.labels...)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("SumSeries(%s, %v) = %q, %v, want %q, error %v", tt.name, tt.labels, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestRunSteps(t *testing.T) {
	calls := 1
	call := func() error {
		calls++
		return nil
	}
	failure := errors.New("device is busy")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "calls_total{device=\"a\"} %d\n", calls)
	}))
	defer server.Close()

	a := &Agent{url: server.URL}
	err := a.RunSteps(context.Background(), []Step{
		{Name: "no action", Want: total("1")},
		{Name: "two calls", Do: []func() error{call, call}, Want: total("3")},
		{Name: "failed call", Do: []func() error{func() error { return failure }, call}, Want: total("4")},
		{Name: "not started", Do: []func() error{call}, Want: total("5")},
	}, func(metrics string) (fmt.Stringer, error) {
		value, err := SumSeries(metrics, "calls_total")
		return total(value), err
	})

	if want := "failed call: " + failure.Error(); err == nil || err.Error() != want || !errors.Is(err, failure) {
		t.Errorf("RunSteps() error = %v, want %s", err, want)
	}
	if calls != 3 {
		t.Errorf("calls = %d, want 3, a step ran after the failed one", calls)
	}
}

func TestStartWithoutAgent(t *testing.T) {
	_, err := Start(context.Background(), filepath.Join(t.TempDir(), "agent"))
	if err == nil || !strings.HasPrefix(err.Error(), "start agent: ") {
		t.Errorf("Start() error = %v, want a start error", err)
	}
}
