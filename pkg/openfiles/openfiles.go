package openfiles

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/cilium/ebpf/link"
	"github.com/jrzayev/kubenpu/pkg/bpfutil"
	"golang.org/x/sys/unix"
)

type Device struct {
	Major uint32
	Minor uint32
}

type Holder struct {
	File     uint64
	CgroupID uint64
	TGID     uint32
	Major    uint32
	Minor    uint32
}

func Snapshot(devices []Device, debug bool) (holders []Holder, err error) {
	if os.Getpid() == 1 {
		return nil, errors.New("host PID namespace required, set hostPID")
	}

	var objs bpfObjects
	if err = loadBpfObjects(&objs, bpfutil.LoadOptions(debug)); err != nil {
		return nil, fmt.Errorf("failed to load open files iterator: %w", err)
	}
	defer func() {
		err = errors.Join(err, objs.Close())
	}()

	for i, device := range devices {
		key := bpfDeviceKey{Major: device.Major, Minor: device.Minor}
		err = objs.OpenDevices.Put(&key, uint8(1))
		if errors.Is(err, unix.E2BIG) {
			log.Printf("open files of %d device nodes are not read, the limit is %d", len(devices)-i, i)
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to add device %d:%d: %w", device.Major, device.Minor, err)
		}
	}

	iter, err := link.AttachIter(link.IterOptions{Program: objs.KubenpuOpenFiles})
	if err != nil {
		return nil, fmt.Errorf("failed to attach open files iterator: %w", err)
	}
	defer func() {
		err = errors.Join(err, iter.Close())
	}()

	reader, err := iter.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open iterator: %w", err)
	}
	defer func() {
		err = errors.Join(err, reader.Close())
	}()

	return decode(reader)
}

func decode(r io.Reader) ([]Holder, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read open files: %w", err)
	}

	size := binary.Size(bpfOpenFile{})
	if len(data)%size != 0 {
		return nil, fmt.Errorf("invalid open files size: got %d bytes, want a multiple of %d", len(data), size)
	}

	files := make([]bpfOpenFile, len(data)/size)
	if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, files); err != nil {
		return nil, fmt.Errorf("failed to decode open files: %w", err)
	}

	holders := make([]Holder, 0, len(files))
	for _, file := range files {
		holders = append(holders, Holder{
			File:     file.File,
			CgroupID: file.CgroupId,
			TGID:     file.Tgid,
			Major:    file.Major,
			Minor:    file.Minor,
		})
	}

	return holders, nil
}
