package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	procGPUs    = "/proc/driver/nvidia/gpus"
	procDevices = "/proc/devices"
	stubModel   = "NVIDIA stub"

	controlPath = "/dev/nvidiactl"
	uvmPath     = "/dev/nvidia-uvm"
	uvmName     = "nvidia-uvm"

	nvidiaMajor  = 195
	controlMinor = 255

	escAlloc = 0x2B
	escFree  = 0x29
	escDup   = 0x34
	escHeap  = 0x4A
	escXfer  = 211

	classMemory    = 0x40
	classClient    = 0x41
	classDevice    = 0x80
	classSubdevice = 0x2080

	heapAllocSize = 2
	heapFree      = 3
	heapVirtual   = 1 << 19

	statusInvalidParent = 0x36
	statusNoMemory      = 0x51

	uvmInitialize  = 0x30000001
	uvmRegisterGPU = 37

	deviceHandle    = 0x5C000001
	subdeviceHandle = 0x5C000002
	invalidHandle   = 0xFFFFFFFF
	invalidPointer  = 0x10
)

type allocParams struct {
	head [16]uint32
	size uint64
	tail [7]uint64
}

type allocCall struct {
	client     uint32
	parent     uint32
	object     uint32
	class      uint32
	params     uint64
	paramsSize uint32
	status     uint32
}

type allocAccessCall struct {
	client     uint32
	parent     uint32
	object     uint32
	class      uint32
	params     uint64
	rights     uint64
	paramsSize uint32
	flags      uint32
	status     uint32
	pad        uint32
}

type freeCall struct {
	client uint32
	parent uint32
	object uint32
	status uint32
}

type dupCall struct {
	client       uint32
	parent       uint32
	object       uint32
	sourceClient uint32
	sourceObject uint32
	flags        uint32
	status       uint32
}

type heapCall struct {
	client   uint32
	parent   uint32
	function uint32
	head     [2]uint32
	status   uint32
	middle   [5]uint32
	object   uint32
	owner    uint32
	flags    uint32
	attr     uint32
	unused   [7]uint32
	size     uint64
	tail     [22]uint32
}

type xferCall struct {
	nr       uint32
	size     uint32
	argument uint64
}

type layout struct {
	access bool
	xfer   bool
}

type statusError uint32

type session struct {
	control int
	gpu     int
	uvm     int
	client  uint32
}

var controlCalls atomic.Int64

func (e statusError) Error() string {
	return fmt.Sprintf("driver status %#x", uint32(e))
}

func checkStatus(status uint32) error {
	if status != 0 {
		return statusError(status)
	}

	return nil
}

func ioctl(fd int, request uintptr, argument unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(argument)); errno != 0 {
		return errno
	}

	return nil
}

func request(nr, size uint32) uintptr {
	return uintptr(3<<30 | size<<16 | 'F'<<8 | nr)
}

func controlIoctl(fd int, nr, size uint32, argument unsafe.Pointer, xfer bool) error {
	controlCalls.Add(1)

	if !xfer {
		return ioctl(fd, request(nr, size), argument)
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()

	pinner.Pin(argument)
	wrapped := &xferCall{nr: nr, size: size, argument: uint64(uintptr(argument))}

	return ioctl(fd, request(escXfer, uint32(unsafe.Sizeof(*wrapped))), unsafe.Pointer(wrapped))
}

func (s *session) allocWithBadXfer() error {
	controlCalls.Add(1)
	wrapped := &xferCall{nr: escAlloc, size: uint32(unsafe.Sizeof(allocCall{})), argument: invalidPointer}

	return ioctl(s.control, request(escXfer, uint32(unsafe.Sizeof(*wrapped))), unsafe.Pointer(wrapped))
}

func (s *session) alloc(parent, object, class uint32, params uint64, l layout) (uint32, error) {
	if l.access {
		call := &allocAccessCall{client: s.client, parent: parent, object: object, class: class, params: params}

		err := controlIoctl(s.control, escAlloc, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call), l.xfer)
		return call.object, errors.Join(err, checkStatus(call.status))
	}

	call := &allocCall{client: s.client, parent: parent, object: object, class: class, params: params}

	err := controlIoctl(s.control, escAlloc, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call), l.xfer)
	return call.object, errors.Join(err, checkStatus(call.status))
}

func (s *session) allocMemory(parent, object uint32, size uint64, l layout) (uint64, error) {
	var pinner runtime.Pinner
	defer pinner.Unpin()

	params := &allocParams{size: size}
	pinner.Pin(params)

	_, err := s.alloc(parent, object, classMemory, uint64(uintptr(unsafe.Pointer(params))), l)
	return params.size, err
}

func (s *session) free(parent, object uint32) error {
	call := &freeCall{client: s.client, parent: parent, object: object}

	err := controlIoctl(s.control, escFree, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call), false)
	return errors.Join(err, checkStatus(call.status))
}

func (s *session) freeWithWrongSize(object uint32) error {
	call := &[2]freeCall{{client: s.client, object: object}}

	return controlIoctl(s.control, escFree, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call), false)
}

func (s *session) dup(parent, object, source uint32) error {
	call := &dupCall{client: s.client, parent: parent, object: object, sourceClient: s.client, sourceObject: source}

	err := controlIoctl(s.control, escDup, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call), false)
	return errors.Join(err, checkStatus(call.status))
}

func (s *session) heap(function, parent, object, flags uint32, size uint64) error {
	call := &heapCall{client: s.client, parent: parent, function: function, object: object, flags: flags, size: size}

	err := controlIoctl(s.control, escHeap, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call), false)
	return errors.Join(err, checkStatus(call.status))
}

func (s *session) addClient() error {
	s.client = 0

	client, err := s.alloc(0, 0, classClient, 0, layout{access: true})
	if err != nil {
		return fmt.Errorf("allocate client: %w", err)
	}
	s.client = client

	if _, err = s.alloc(client, deviceHandle, classDevice, 0, layout{access: true}); err != nil {
		return fmt.Errorf("allocate device: %w", err)
	}

	if _, err = s.alloc(deviceHandle, subdeviceHandle, classSubdevice, 0, layout{}); err != nil {
		return fmt.Errorf("allocate subdevice: %w", err)
	}

	return nil
}

func (s *session) open(gpu string) error {
	var err error

	if s.control, err = openNode(controlPath, nvidiaMajor, controlMinor); err != nil {
		return err
	}

	minor, err := readMinor(gpu)
	if err != nil {
		return err
	}

	path := "/dev/nvidia" + strconv.FormatUint(uint64(minor), 10)
	if s.gpu, err = openNode(path, nvidiaMajor, minor); err != nil {
		return err
	}

	return s.addClient()
}

func (s *session) openUvm() error {
	major, err := readUvmMajor()
	if err != nil {
		return err
	}

	s.uvm, err = openNode(uvmPath, major, 0)
	return err
}

func (s *session) uvmCalls(count int) error {
	for i := range count {
		command := uintptr(uvmInitialize)
		if i%2 == 1 {
			command = uvmRegisterGPU
		}

		if err := ioctl(s.uvm, command, nil); err != nil {
			return fmt.Errorf("uvm ioctl %#x: %w", command, err)
		}
	}

	return nil
}

func (s *session) close() error {
	var errs []error

	for _, fd := range []int{s.uvm, s.gpu, s.control} {
		if fd > 0 {
			errs = append(errs, unix.Close(fd))
		}
	}

	*s = session{}
	return errors.Join(errs...)
}

func openNode(path string, major, minor uint32) (int, error) {
	device := unix.Mkdev(major, minor)
	if device > math.MaxInt32 {
		return 0, fmt.Errorf("device number %d:%d of %s is too large", major, minor, path)
	}

	var stat unix.Stat_t
	err := unix.Stat(path, &stat)
	if err == nil && stat.Rdev != device {
		err = errors.Join(os.Remove(path), unix.ENOENT)
	}
	if errors.Is(err, unix.ENOENT) {
		err = unix.Mknod(path, unix.S_IFCHR|0o600, int(device))
	}
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", path, err)
	}

	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", path, err)
	}

	return fd, nil
}

func findGPU() (string, error) {
	paths, _ := filepath.Glob(filepath.Join(procGPUs, "*", "information"))
	if len(paths) == 0 {
		return "", fmt.Errorf("no GPU in %s", procGPUs)
	}

	data, err := os.ReadFile(paths[0])
	if err != nil {
		return "", fmt.Errorf("read GPU: %w", err)
	}
	if !strings.Contains(string(data), stubModel) {
		return "", fmt.Errorf("%s does not belong to the stub driver", paths[0])
	}

	return filepath.Base(filepath.Dir(paths[0])), nil
}

func readMinor(gpu string) (uint32, error) {
	data, err := os.ReadFile(filepath.Join(procGPUs, gpu, "information"))
	if err != nil {
		return 0, fmt.Errorf("read GPU: %w", err)
	}

	_, after, ok := strings.Cut(string(data), "Device Minor:")
	if !ok {
		return 0, fmt.Errorf("GPU %s has no device minor", gpu)
	}

	line, _, _ := strings.Cut(after, "\n")
	minor, err := strconv.ParseUint(strings.TrimSpace(line), 10, 8)
	if err != nil {
		return 0, fmt.Errorf("read device minor: %w", err)
	}

	return uint32(minor), nil
}

func readUvmMajor() (uint32, error) {
	data, err := os.ReadFile(procDevices)
	if err != nil {
		return 0, fmt.Errorf("read majors: %w", err)
	}

	for line := range strings.Lines(string(data)) {
		number, name, _ := strings.Cut(strings.TrimSpace(line), " ")
		if name != uvmName {
			continue
		}

		major, err := strconv.ParseUint(number, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("read major of %s: %w", uvmName, err)
		}

		return uint32(major), nil
	}

	return 0, fmt.Errorf("%s is not in %s", uvmName, procDevices)
}
