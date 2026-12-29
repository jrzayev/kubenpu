package dashboards

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jrzayev/kubenpu/pkg/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

const gridWidth = 24

var (
	metricPattern = regexp.MustCompile(`\bkubenpu_\w+`)
	namePattern   = regexp.MustCompile(`fqName: "([^"]+)"`)
)

type gridPos struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}

type panel struct {
	ID      int     `json:"id"`
	Title   string  `json:"title"`
	GridPos gridPos `json:"gridPos"`
	Panels  []panel `json:"panels"`
}

type dashboard struct {
	UID    string  `json:"uid"`
	Title  string  `json:"title"`
	Panels []panel `json:"panels"`
}

func readDashboards(t *testing.T) map[string][]byte {
	t.Helper()

	paths, err := filepath.Glob("*.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("Glob() = %v, %v, want dashboards", paths, err)
	}

	files := make(map[string][]byte, len(paths))
	for _, path := range paths {
		if files[path], err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	}

	return files
}

func (p panel) overlaps(other panel) bool {
	a, b := p.GridPos, other.GridPos
	return a.X < b.X+b.W && b.X < a.X+a.W && a.Y < b.Y+b.H && b.Y < a.Y+a.H
}

func checkLayout(t *testing.T, panels []panel) {
	t.Helper()

	for i, p := range panels {
		pos := p.GridPos
		if pos.X < 0 || pos.Y < 0 || pos.W <= 0 || pos.H <= 0 || pos.X+pos.W > gridWidth {
			t.Errorf("panel %q has an invalid position %+v", p.Title, pos)
		}

		for _, other := range panels[:i] {
			if p.overlaps(other) {
				t.Errorf("panel %q overlaps panel %q", p.Title, other.Title)
			}
		}

		checkLayout(t, p.Panels)
	}
}

func panelIDs(panels []panel) []int {
	var ids []int
	for _, p := range panels {
		ids = append(ids, p.ID)
		ids = append(ids, panelIDs(p.Panels)...)
	}

	return ids
}

func queries(value any) []string {
	var found []string

	switch v := value.(type) {
	case []any:
		for _, item := range v {
			found = append(found, queries(item)...)
		}
	case map[string]any:
		for key, item := range v {
			text, ok := item.(string)
			if ok && slices.Contains([]string{"expr", "query", "definition"}, key) {
				found = append(found, text)
			}
			found = append(found, queries(item)...)
		}
	}

	return found
}

func seriesNames(t *testing.T) map[string]struct{} {
	t.Helper()

	collector := metrics.NewCollector()
	collector.RecordIoctl(metrics.Target{}, metrics.IoctlCall{Kind: "submit"})

	descs := make(chan *prometheus.Desc)
	go func() {
		defer close(descs)
		collector.Describe(descs)
	}()

	names := make(map[string]struct{})
	for desc := range descs {
		match := namePattern.FindStringSubmatch(desc.String())
		if match == nil {
			t.Fatalf("metric name not found in %s", desc)
		}
		names[match[1]] = struct{}{}
	}

	registry := prometheus.NewRegistry()
	registry.MustRegister(collector)

	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	for _, family := range families {
		if family.GetType().String() != "HISTOGRAM" {
			continue
		}

		delete(names, family.GetName())
		for _, suffix := range []string{"_bucket", "_sum", "_count"} {
			names[family.GetName()+suffix] = struct{}{}
		}
	}

	return names
}

func TestPanels(t *testing.T) {
	uids := make(map[string]string)

	for path, data := range readDashboards(t) {
		t.Run(path, func(t *testing.T) {
			var d dashboard
			if err := json.Unmarshal(data, &d); err != nil {
				t.Fatalf("invalid dashboard: %v", err)
			}

			if d.UID == "" || d.Title == "" || len(d.Panels) == 0 {
				t.Errorf("dashboard has uid %q, title %q and %d panels, want all of them", d.UID, d.Title, len(d.Panels))
			}
			if other, ok := uids[d.UID]; ok {
				t.Errorf("uid %q is already used in %s", d.UID, other)
			}
			uids[d.UID] = path

			ids := panelIDs(d.Panels)
			slices.Sort(ids)
			if unique := slices.Compact(slices.Clone(ids)); len(unique) != len(ids) {
				t.Errorf("panel ids %v are not unique", ids)
			}

			checkLayout(t, d.Panels)
		})
	}
}

func TestQueriesUseExistingMetrics(t *testing.T) {
	names := seriesNames(t)

	for path, data := range readDashboards(t) {
		t.Run(path, func(t *testing.T) {
			var content any
			if err := json.Unmarshal(data, &content); err != nil {
				t.Fatalf("invalid dashboard: %v", err)
			}

			used := metricPattern.FindAllString(strings.Join(queries(content), "\n"), -1)
			if len(used) == 0 {
				t.Error("no kubenpu metric found in the queries")
			}

			slices.Sort(used)
			for _, name := range slices.Compact(used) {
				if _, ok := names[name]; !ok {
					t.Errorf("metric %s does not exist in pkg/metrics", name)
				}
			}
		})
	}
}
