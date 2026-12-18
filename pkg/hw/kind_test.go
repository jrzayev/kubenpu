package hw

import "testing"

func TestKindString(t *testing.T) {
	tests := []struct {
		kind Kind
		want string
	}{
		{KindSubmit, "submit"},
		{KindAlloc, "alloc"},
		{KindWait, "wait"},
		{KindUnknown, "unknown"},
		{Kind(255), "unknown"},
	}

	for _, tt := range tests {
		if got := tt.kind.String(); got != tt.want {
			t.Errorf("Kind(%d).String() = %q, want %q", tt.kind, got, tt.want)
		}
	}
}

func TestKindValuesMatchBPF(t *testing.T) {
	tests := []struct {
		kind Kind
		want uint8
	}{
		{KindUnknown, 0},
		{KindSubmit, 1},
		{KindAlloc, 2},
		{KindWait, 3},
	}

	for _, tt := range tests {
		if uint8(tt.kind) != tt.want {
			t.Errorf("%s = %d, want %d", tt.kind, uint8(tt.kind), tt.want)
		}
	}
}
