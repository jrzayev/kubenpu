package lsm

import (
	"strings"
	"testing"
)

func TestNewPolicyErrors(t *testing.T) {
	tests := []struct {
		name  string
		mode  string
		allow []string
		deny  []string
	}{
		{"unknown mode", "Enforce", []string{"a"}, nil},
		{"empty mode", "", nil, nil},
		{"audit without lists", ModeAudit, nil, nil},
		{"enforce without lists", ModeEnforce, nil, nil},
		{"both lists", ModeEnforce, []string{"a"}, []string{"b"}},
		{"invalid characters", ModeEnforce, []string{"Team_A"}, nil},
		{"too long", ModeAudit, nil, []string{strings.Repeat("a", maxNamespaceLength+1)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if p, err := NewPolicy(tt.mode, tt.allow, tt.deny); err == nil {
				t.Errorf("NewPolicy() = %+v, want error", p)
			}
		})
	}
}

func TestPolicyOff(t *testing.T) {
	p, err := NewPolicy(ModeOff, nil, nil)
	if err != nil {
		t.Fatalf("NewPolicy(off) error = %v", err)
	}

	if p.Active() {
		t.Error("Active() = true, want false")
	}

	if _, err = New(p, false); err == nil {
		t.Error("New(off) error = nil, want error")
	}
}

func TestPolicyAllows(t *testing.T) {
	tests := []struct {
		name    string
		allow   []string
		deny    []string
		want    map[string]bool
		unknown bool
		text    string
	}{
		{
			name:    "allow list",
			allow:   []string{"team-a", "team-b"},
			want:    map[string]bool{"team-a": true, "team-b": true, "team": false, "kube-system": false},
			unknown: false,
			text:    "mode=enforce allow=team-a,team-b",
		},
		{
			name:    "deny list",
			deny:    []string{"team-a"},
			want:    map[string]bool{"team-a": false, "team-b": true, "kube-system": true},
			unknown: true,
			text:    "mode=enforce deny=team-a",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewPolicy(ModeEnforce, tt.allow, tt.deny)
			if err != nil {
				t.Fatalf("NewPolicy() error = %v", err)
			}

			for namespace, want := range tt.want {
				if got := p.Allows(namespace); got != want {
					t.Errorf("Allows(%q) = %v, want %v", namespace, got, want)
				}
			}

			if got := p.AllowsUnknown(); got != tt.unknown {
				t.Errorf("AllowsUnknown() = %v, want %v", got, tt.unknown)
			}
			if got := p.String(); got != tt.text {
				t.Errorf("String() = %q, want %q", got, tt.text)
			}
		})
	}
}
