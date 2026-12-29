package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	kfdPath   = "/dev/kfd"
	nodesPath = "/sys/class/kfd/kfd/topology/nodes"
	procPath  = "/sys/class/kfd/kfd/proc"
	stubModel = "kubenpu-stub"

	iocGetVersion    = 0x01
	iocCreateQueue   = 0x02
	iocDestroyQueue  = 0x03
	iocWaitEvents    = 0x0C
	iocAllocMemory   = 0x16
	iocFreeMemory    = 0x17
	iocCreateProcess = 0x27
	iocSubmitDRM     = 0x44

	iocWrite = 1
	iocRead  = 2

	flagVRAM  = 1 << 0
	flagGTT   = 1 << 1
	flagQueue = 1 << 27

	functionMask   = 0x7
	invalidPointer = 0x10
)

type versionCall struct {
	major uint32
	minor uint32
}

type queueCall struct {
	addresses  [4]uint64
	ringSize   uint32
	gpu        uint32
	queueType  uint32
	percentage uint32
	priority   uint32
	id         uint32
	buffers    [4]uint64
}

type destroyQueueCall struct {
	id  uint32
	pad uint32
}

type waitCall struct {
	events  uint64
	count   uint32
	all     uint32
	timeout uint32
	result  uint32
}

type allocCall struct {
	address uint64
	size    uint64
	handle  uint64
	offset  uint64
	gpu     uint32
	flags   uint32
}

type freeCall struct {
	handle uint64
}

type submitCall struct {
	unused [3]uint64
}

type gpu struct {
	id       uint32
	address  string
	units    uint64
	renderer uint32
}

type session struct {
	fd int
}

var kfdCalls atomic.Int64

func request(direction, kind, nr, size uint32) uintptr {
	return uintptr(direction<<30 | size<<16 | kind<<8 | nr)
}

func ioctl(fd int, request uintptr, argument unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(argument)); errno != 0 {
		return errno
	}

	return nil
}

func (s *session) call(direction, nr, size uint32, argument unsafe.Pointer) error {
	kfdCalls.Add(1)

	return ioctl(s.fd, request(direction, 'K', nr, size), argument)
}

func (s *session) open() error {
	fd, err := unix.Open(kfdPath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", kfdPath, err)
	}
	s.fd = fd

	return s.version()
}

func (s *session) version() error {
	call := &versionCall{}
	return s.call(iocRead, iocGetVersion, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call))
}

func (s *session) allocWithSize(g gpu, size uint64, flags, argumentSize uint32) (uint64, error) {
	call := &struct {
		allocCall
		newer [2]uint64
	}{allocCall: allocCall{size: size, gpu: g.id, flags: flags}}

	err := s.call(iocRead|iocWrite, iocAllocMemory, argumentSize, unsafe.Pointer(call))
	return call.handle, err
}

func (s *session) alloc(g gpu, size uint64, flags uint32) (uint64, error) {
	return s.allocWithSize(g, size, flags, uint32(unsafe.Sizeof(allocCall{})))
}

func (s *session) allocWithBadArgument() error {
	kfdCalls.Add(1)

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(s.fd),
		request(iocRead|iocWrite, 'K', iocAllocMemory, uint32(unsafe.Sizeof(allocCall{}))), invalidPointer)
	return errno
}

func (s *session) free(handle uint64) error {
	call := &freeCall{handle: handle}
	return s.call(iocWrite, iocFreeMemory, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call))
}

func (s *session) createQueue(g gpu, percentage uint32) (uint32, error) {
	call := &queueCall{gpu: g.id, percentage: percentage}

	err := s.call(iocRead|iocWrite, iocCreateQueue, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call))
	return call.id, err
}

func (s *session) destroyQueue(id uint32) error {
	call := &destroyQueueCall{id: id}
	return s.call(iocRead|iocWrite, iocDestroyQueue, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call))
}

func (s *session) wait(timeoutMs uint32) error {
	call := &waitCall{timeout: timeoutMs}
	return s.call(iocRead|iocWrite, iocWaitEvents, uint32(unsafe.Sizeof(*call)), unsafe.Pointer(call))
}

func (s *session) createProcess() error {
	return s.call(0, iocCreateProcess, 0, nil)
}

func (s *session) close() error {
	if s.fd == 0 {
		return nil
	}

	fd := s.fd
	s.fd = 0
	return unix.Close(fd)
}

func submitDRM(g gpu) error {
	path := "/dev/dri/renderD" + strconv.FormatUint(uint64(g.renderer), 10)

	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}

	call := &submitCall{}
	err = ioctl(fd, request(iocRead|iocWrite, 'd', iocSubmitDRM, uint32(unsafe.Sizeof(*call))), unsafe.Pointer(call))
	return errors.Join(err, unix.Close(fd))
}

func findGPUs() ([]gpu, error) {
	nodes, err := os.ReadDir(nodesPath)
	if err != nil {
		return nil, fmt.Errorf("read GPUs: %w", err)
	}

	var gpus []gpu
	for _, node := range nodes {
		g, gerr := readGPU(filepath.Join(nodesPath, node.Name()))
		if gerr != nil {
			return nil, gerr
		}
		if g.id != 0 {
			gpus = append(gpus, g)
		}
	}
	if len(gpus) == 0 {
		return nil, fmt.Errorf("no GPU in %s", nodesPath)
	}

	return gpus, nil
}

func readGPU(path string) (gpu, error) {
	id, err := os.ReadFile(filepath.Join(path, "gpu_id"))
	if err != nil {
		return gpu{}, fmt.Errorf("read GPU: %w", err)
	}
	if strings.TrimSpace(string(id)) == "0" {
		return gpu{}, nil
	}

	name, err := os.ReadFile(filepath.Join(path, "name"))
	if err != nil {
		return gpu{}, fmt.Errorf("read GPU: %w", err)
	}
	if strings.TrimSpace(string(name)) != stubModel {
		return gpu{}, fmt.Errorf("%s does not belong to the stub driver", path)
	}

	properties, err := os.ReadFile(filepath.Join(path, "properties"))
	if err != nil {
		return gpu{}, fmt.Errorf("read GPU: %w", err)
	}

	return parseGPU(string(id), string(properties))
}

func parseGPU(id, properties string) (gpu, error) {
	values := map[string]uint32{"gpu_id": 0, "simd_count": 0, "simd_per_cu": 0, "location_id": 0, "domain": 0, "drm_render_minor": 0}

	for line := range strings.Lines("gpu_id " + id + "\n" + properties) {
		name, text, _ := strings.Cut(strings.TrimSpace(line), " ")
		if _, ok := values[name]; !ok {
			continue
		}

		value, err := strconv.ParseUint(strings.TrimSpace(text), 10, 32)
		if err != nil {
			return gpu{}, fmt.Errorf("invalid %s of a GPU: %w", name, err)
		}
		values[name] = uint32(value)
	}
	if values["simd_per_cu"] == 0 {
		return gpu{}, errors.New("GPU has no compute units")
	}

	location := values["location_id"] &^ functionMask
	return gpu{
		id:       values["gpu_id"],
		address:  fmt.Sprintf("%04x:%02x:%02x.0", values["domain"], location>>8, location>>3&0x1F),
		units:    uint64(values["simd_count"] / values["simd_per_cu"]),
		renderer: values["drm_render_minor"],
	}, nil
}
