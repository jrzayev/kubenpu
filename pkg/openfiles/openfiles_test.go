package openfiles

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
	"unsafe"
)

func TestOpenFileSize(t *testing.T) {
	if got := unsafe.Sizeof(bpfOpenFile{}); got != 32 {
		t.Errorf("sizeof(open_file) = %d, want 32", got)
	}
}

func TestSpecLoads(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf() error = %v", err)
	}

	if spec.Programs[bpfProgKubenpuOpenFiles] == nil {
		t.Errorf("program %s is missing", bpfProgKubenpuOpenFiles)
	}
}

func TestDecode(t *testing.T) {
	var buf bytes.Buffer
	files := []bpfOpenFile{
		{File: 0xffff888100000000, CgroupId: 1 << 40, Tgid: 42, Major: 226, Minor: 128},
		{CgroupId: 7, Tgid: 43, Major: 261},
	}
	if err := binary.Write(&buf, binary.LittleEndian, files); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()

	got, err := decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode() error = %v", err)
	}

	want := []Holder{
		{File: 0xffff888100000000, CgroupID: 1 << 40, TGID: 42, Major: 226, Minor: 128},
		{CgroupID: 7, TGID: 43, Major: 261},
	}
	if !slices.Equal(got, want) {
		t.Errorf("decode() = %+v, want %+v", got, want)
	}

	if _, err := decode(bytes.NewReader(data[:len(data)-1])); err == nil {
		t.Error("decode() of truncated data error = nil, want error")
	}

	if got, err := decode(bytes.NewReader(nil)); err != nil || len(got) != 0 {
		t.Errorf("decode() of empty data = %+v, %v, want empty, nil", got, err)
	}
}
