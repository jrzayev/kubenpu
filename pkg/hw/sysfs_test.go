package hw

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadUintAttr(t *testing.T) {
	dir := t.TempDir()

	files := map[string]string{
		"valid":    "12345\n",
		"negative": "-1\n",
		"text":     "busy\n",
		"empty":    "",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}

	tests := []struct {
		name    string
		want    uint64
		ok      bool
		wantErr bool
	}{
		{"valid", 12345, true, false},
		{"missing", 0, false, false},
		{"negative", 0, false, true},
		{"text", 0, false, true},
		{"empty", 0, false, true},
	}

	for _, tt := range tests {
		got, ok, err := ReadUintAttr(dir, tt.name)
		if got != tt.want || ok != tt.ok || (err != nil) != tt.wantErr {
			t.Errorf("ReadUintAttr(%q) = %d, %v, %v, want %d, %v, error %v",
				tt.name, got, ok, err, tt.want, tt.ok, tt.wantErr)
		}
	}
}
