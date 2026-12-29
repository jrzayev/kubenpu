package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/jrzayev/kubenpu/hack/internal/testagent"
	"golang.org/x/sys/unix"
)

const (
	vfioCheckExtension    = 0x3B65
	vfioSetIommu          = 0x3B66
	vfioGroupSetContainer = 0x3B68
	vfioGroupGetDeviceFD  = 0x3B6A
	vfioDeviceGetRegion   = 0x3B6C
	vfioDeviceSetIrqs     = 0x3B6E
	vfioIommuMapDMA       = 0x3B71
	vfioIommuUnmapDMA     = 0x3B72
	vfioDeviceBindIommufd = 0x3B76

	vfioType1v2Iommu = 3
	vfioUpdateVaddr  = 10

	dmaRead     = 1 << 0
	dmaWrite    = 1 << 1
	dmaVaddr    = 1 << 2
	dmaUnmapAll = 1 << 1

	irqDataNone    = 1 << 0
	irqDataEventfd = 1 << 2
	irqTrigger     = 1 << 5
	irqIndexMSI    = 1
	irqIndexMSIX   = 2

	regionBar0   = 0
	regionConfig = 7

	pciCommand          = 0x04
	pciCommandBusMaster = 1 << 2

	eduRaiseIrq = 0x60
	eduAckIrq   = 0x64

	igbPciID          = "8086:10c9"
	igbIrqConfig      = 0x1514
	igbIrqConfigMSIX  = 1<<4 | 1<<31
	igbIrqRaise       = 0x1520
	igbIrqUnmask      = 0x1524
	igbIrqAutoClear   = 0x152C
	igbIrqAck         = 0x1580
	msixVectors       = 8
	allMsixVectorBits = 1<<msixVectors - 1

	dmaIova          = 1 << 32
	extraDMA         = 1 << 20
	interruptTimeout = 5000
	maxInterrupts    = 1000000
	maxDMAMiB        = 1024
)

var (
	pciAddressPattern = regexp.MustCompile(`^[0-9a-f]{4,8}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	msixStart         = []int{0, 2, 3, 7}
)

type config struct {
	device      string
	interrupts  int
	dmaMiB      int
	hold        time.Duration
	rearm       bool
	updateVaddr bool
	unmapAll    bool
	cdev        bool
	agent       string
}

func (c config) validate() error {
	if !pciAddressPattern.MatchString(c.device) {
		return fmt.Errorf("device must be a PCI address like 0000:00:03.0, got %q", c.device)
	}

	if c.interrupts < 0 || c.interrupts > maxInterrupts {
		return fmt.Errorf("interrupts must be between 0 and %d, got %d", maxInterrupts, c.interrupts)
	}

	if c.dmaMiB < 0 || c.dmaMiB > maxDMAMiB {
		return fmt.Errorf("dma must be between 0 and %d MiB, got %d", maxDMAMiB, c.dmaMiB)
	}

	if c.hold < 0 {
		return fmt.Errorf("hold must be >= 0, got %s", c.hold)
	}

	if c.cdev && c.dmaMiB > 0 {
		return errors.New("cdev does not support dma, set -dma 0")
	}

	if c.agent != "" && (c.cdev || c.interrupts == 0 || c.dmaMiB == 0) {
		return errors.New("agent needs interrupts and dma and does not support cdev")
	}

	return nil
}

type dmaMap struct {
	argsz uint32
	flags uint32
	vaddr uint64
	iova  uint64
	size  uint64
}

type dmaUnmap struct {
	argsz uint32
	flags uint32
	iova  uint64
	size  uint64
}

type regionInfo struct {
	argsz     uint32
	flags     uint32
	index     uint32
	capOffset uint32
	size      uint64
	offset    uint64
}

type irqSet struct {
	argsz uint32
	flags uint32
	index uint32
	start uint32
	count uint32
	fds   [msixVectors]int32
}

type bindIommufd struct {
	argsz   uint32
	flags   uint32
	iommufd int32
	devid   uint32
}

type session struct {
	container int
	group     int
	device    int
	msix      bool
	eventfds  map[int]int
	bar       []byte
	memory    []byte
	received  uint64
}

func ioctl(name string, fd int, request uintptr, arg unsafe.Pointer) (int, error) {
	ret, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(arg))
	if errno != 0 {
		return 0, fmt.Errorf("%s: %w", name, errno)
	}

	return int(ret), nil
}

func ioctlValue(name string, fd int, request, value uintptr) (int, error) {
	ret, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, value)
	if errno != 0 {
		return 0, fmt.Errorf("%s: %w", name, errno)
	}

	return int(ret), nil
}

func descriptor(fd int) (int32, error) {
	if fd < 0 || fd > math.MaxInt32 {
		return 0, fmt.Errorf("invalid file descriptor %d", fd)
	}

	return int32(fd), nil
}

func openFile(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", path, err)
	}

	return fd, nil
}

func (s *session) openGroup(address string) error {
	link, err := os.Readlink(filepath.Join("/sys/bus/pci/devices", address, "iommu_group"))
	if err != nil {
		return fmt.Errorf("find IOMMU group: %w", err)
	}

	if s.container, err = openFile("/dev/vfio/vfio"); err != nil {
		return err
	}

	if s.group, err = openFile(filepath.Join("/dev/vfio", filepath.Base(link))); err != nil {
		return err
	}

	container, err := descriptor(s.container)
	if err != nil {
		return err
	}

	if _, err = ioctl("VFIO_GROUP_SET_CONTAINER", s.group, vfioGroupSetContainer, unsafe.Pointer(&container)); err != nil {
		return err
	}

	if _, err = ioctlValue("VFIO_SET_IOMMU", s.container, vfioSetIommu, vfioType1v2Iommu); err != nil {
		return err
	}

	name, err := unix.BytePtrFromString(address)
	if err != nil {
		return err
	}

	s.device, err = ioctl("VFIO_GROUP_GET_DEVICE_FD", s.group, vfioGroupGetDeviceFD, unsafe.Pointer(name))
	return err
}

func (s *session) openCdev(address string) error {
	names, _ := filepath.Glob(filepath.Join("/sys/bus/pci/devices", address, "vfio-dev", "vfio*"))
	if len(names) == 0 {
		return fmt.Errorf("%s has no VFIO character device", address)
	}

	iommufd, err := openFile("/dev/iommu")
	if err != nil {
		return err
	}

	if s.device, err = openFile(filepath.Join("/dev/vfio/devices", filepath.Base(names[0]))); err != nil {
		return err
	}

	bind := bindIommufd{}
	bind.argsz = uint32(unsafe.Sizeof(bind))
	if bind.iommufd, err = descriptor(iommufd); err != nil {
		return err
	}

	_, err = ioctl("VFIO_DEVICE_BIND_IOMMUFD", s.device, vfioDeviceBindIommufd, unsafe.Pointer(&bind))
	return err
}

func (s *session) mapDMA(flags uint32, vaddr, iova, size uint64) error {
	arg := dmaMap{flags: flags, vaddr: vaddr, iova: iova, size: size}
	arg.argsz = uint32(unsafe.Sizeof(arg))
	_, err := ioctl("VFIO_IOMMU_MAP_DMA", s.container, vfioIommuMapDMA, unsafe.Pointer(&arg))
	return err
}

func (s *session) unmapDMA(flags uint32, iova, size uint64) (uint64, error) {
	arg := dmaUnmap{flags: flags, iova: iova, size: size}
	arg.argsz = uint32(unsafe.Sizeof(arg))
	_, err := ioctl("VFIO_IOMMU_UNMAP_DMA", s.container, vfioIommuUnmapDMA, unsafe.Pointer(&arg))
	return arg.size, err
}

func (s *session) mapExtraDMA() error {
	size := uint64(len(s.memory)) - extraDMA
	vaddr := uint64(uintptr(unsafe.Pointer(&s.memory[size])))
	return s.mapDMA(dmaRead|dmaWrite, vaddr, dmaIova+size, extraDMA)
}

func (s *session) setupDMA(size uint64, updateVaddr bool) error {
	length := size + extraDMA
	if length > math.MaxInt32 {
		return fmt.Errorf("DMA memory of %d bytes is too large", length)
	}

	var err error
	s.memory, err = unix.Mmap(-1, 0, int(length), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return fmt.Errorf("allocate DMA memory: %w", err)
	}
	vaddr := uint64(uintptr(unsafe.Pointer(&s.memory[0])))

	if err = s.mapDMA(dmaRead|dmaWrite, vaddr, dmaIova, size); err != nil {
		return err
	}

	if err = s.mapExtraDMA(); err != nil {
		return err
	}

	if _, err = s.unmapDMA(0, dmaIova+size, extraDMA); err != nil {
		return err
	}

	if !updateVaddr {
		return nil
	}

	supported, err := ioctlValue("VFIO_CHECK_EXTENSION", s.container, vfioCheckExtension, vfioUpdateVaddr)
	if err != nil {
		return err
	}
	if supported == 0 {
		return errors.New("kernel does not support VFIO_UPDATE_VADDR")
	}

	if _, err = s.unmapDMA(dmaVaddr, dmaIova, size); err != nil {
		return err
	}

	return s.mapDMA(dmaVaddr, vaddr, dmaIova, size)
}

func (s *session) region(index uint32) (int64, int, error) {
	info := regionInfo{index: index}
	info.argsz = uint32(unsafe.Sizeof(info))
	if _, err := ioctl("VFIO_DEVICE_GET_REGION_INFO", s.device, vfioDeviceGetRegion, unsafe.Pointer(&info)); err != nil {
		return 0, 0, err
	}

	if info.offset > math.MaxInt64 || info.size > math.MaxInt32 {
		return 0, 0, fmt.Errorf("region %d is too large: offset %d, size %d", index, info.offset, info.size)
	}

	return int64(info.offset), int(info.size), nil
}

func (s *session) enableBusMaster() error {
	offset, _, err := s.region(regionConfig)
	if err != nil {
		return err
	}

	var command [2]byte
	if _, err = unix.Pread(s.device, command[:], offset+pciCommand); err != nil {
		return fmt.Errorf("read PCI command: %w", err)
	}

	value := binary.LittleEndian.Uint16(command[:]) | pciCommandBusMaster
	binary.LittleEndian.PutUint16(command[:], value)
	if _, err = unix.Pwrite(s.device, command[:], offset+pciCommand); err != nil {
		return fmt.Errorf("write PCI command: %w", err)
	}

	return nil
}

func (s *session) setupInterrupts() error {
	if err := s.enableBusMaster(); err != nil {
		return err
	}

	offset, size, err := s.region(regionBar0)
	if err != nil {
		return err
	}

	s.bar, err = unix.Mmap(s.device, offset, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("map BAR0: %w", err)
	}

	if !s.msix {
		return s.setNewEventfds(0)
	}

	s.writeRegister(igbIrqConfig, igbIrqConfigMSIX)
	s.writeRegister(igbIrqAutoClear, allMsixVectorBits)
	s.writeRegister(igbIrqUnmask, allMsixVectorBits)
	return s.setNewEventfds(msixStart...)
}

func (s *session) setNewEventfds(vectors ...int) error {
	old := s.eventfds
	s.eventfds = make(map[int]int, len(vectors))

	for _, vector := range vectors {
		eventfd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
		if err != nil {
			return fmt.Errorf("create eventfd: %w", err)
		}
		s.eventfds[vector] = eventfd
	}

	return errors.Join(s.enableInterrupts(), closeEventfds(old))
}

func closeEventfds(eventfds map[int]int) error {
	var errs []error
	for _, eventfd := range slices.Compact(slices.Sorted(maps.Values(eventfds))) {
		errs = append(errs, unix.Close(eventfd))
	}

	return errors.Join(errs...)
}

func (s *session) setIrqs(arg irqSet) error {
	arg.argsz = uint32(unsafe.Sizeof(arg))
	arg.index = irqIndexMSI
	if s.msix {
		arg.index = irqIndexMSIX
	}

	_, err := ioctl("VFIO_DEVICE_SET_IRQS", s.device, vfioDeviceSetIrqs, unsafe.Pointer(&arg))
	return err
}

func (s *session) enableInterrupts() error {
	arg := irqSet{flags: irqDataEventfd | irqTrigger, count: 1}
	if s.msix {
		arg.count = msixVectors
	}

	for vector := range arg.fds {
		arg.fds[vector] = -1
	}
	for vector, eventfd := range s.eventfds {
		fd, err := descriptor(eventfd)
		if err != nil {
			return err
		}
		arg.fds[vector] = fd
	}

	return s.setIrqs(arg)
}

func (s *session) disableInterrupts() error {
	return s.setIrqs(irqSet{flags: irqDataNone | irqTrigger})
}

func (s *session) writeRegister(offset int, value uint32) {
	atomic.StoreUint32((*uint32)(unsafe.Pointer(&s.bar[offset])), value)
}

func (s *session) raiseIrq(vector int) {
	if s.msix {
		s.writeRegister(igbIrqRaise, 1<<vector)
		return
	}

	s.writeRegister(eduRaiseIrq, 1)
}

func (s *session) ackIrq(vector int) {
	if s.msix {
		s.writeRegister(igbIrqAck, 1<<vector)
		s.writeRegister(igbIrqUnmask, 1<<vector)
		return
	}

	s.writeRegister(eduAckIrq, 1)
}

func (s *session) raiseAll(count int) error {
	for _, vector := range slices.Sorted(maps.Keys(s.eventfds)) {
		if err := s.raise(vector, count); err != nil {
			return err
		}
	}

	return nil
}

func (s *session) raise(vector, count int) error {
	eventfd, err := descriptor(s.eventfds[vector])
	if err != nil {
		return err
	}

	for range count {
		s.raiseIrq(vector)

		fds := []unix.PollFd{{Fd: eventfd, Events: unix.POLLIN}}
		n, err := unix.Poll(fds, interruptTimeout)
		if errors.Is(err, unix.EINTR) {
			n, err = unix.Poll(fds, interruptTimeout)
		}
		if err != nil {
			return fmt.Errorf("wait for interrupt: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("no interrupt of vector %d after %d ms, received %d", vector, interruptTimeout, s.received)
		}

		var value [8]byte
		if _, err = unix.Read(s.eventfds[vector], value[:]); err != nil {
			return fmt.Errorf("read eventfd: %w", err)
		}
		s.received += binary.NativeEndian.Uint64(value[:])
		s.ackIrq(vector)
	}

	return nil
}

func (s *session) setup(cfg config) error {
	pciID, err := readPciID(cfg.device)
	if err != nil {
		return err
	}
	s.msix = pciID == igbPciID

	open := s.openGroup
	if cfg.cdev {
		open = s.openCdev
	}
	if err = open(cfg.device); err != nil {
		return err
	}

	if cfg.dmaMiB > 0 {
		if err = s.setupDMA(uint64(cfg.dmaMiB)<<20, cfg.updateVaddr); err != nil {
			return err
		}
	}

	if cfg.interrupts > 0 {
		return s.setupInterrupts()
	}

	return nil
}

func (s *session) close() error {
	var errs []error

	for _, memory := range [][]byte{s.bar, s.memory} {
		if memory != nil {
			errs = append(errs, unix.Munmap(memory))
		}
	}

	errs = append(errs, closeEventfds(s.eventfds))
	for _, fd := range []int{s.device, s.group, s.container} {
		if fd > 0 {
			errs = append(errs, unix.Close(fd))
		}
	}

	*s = session{}
	return errors.Join(errs...)
}

func run(ctx context.Context, cfg config) error {
	s := &session{}
	if err := s.setup(cfg); err != nil {
		return err
	}

	if cfg.interrupts > 0 {
		if err := s.raiseAll(cfg.interrupts / 2); err != nil {
			return err
		}

		if cfg.rearm {
			if err := errors.Join(s.disableInterrupts(), s.enableInterrupts()); err != nil {
				return err
			}
		}

		if err := s.raiseAll(cfg.interrupts - cfg.interrupts/2); err != nil {
			return err
		}
	}

	fmt.Printf("device %s: pid %d, %d interrupts received, %d MiB mapped\n", cfg.device, os.Getpid(), s.received, cfg.dmaMiB)
	testagent.Hold(ctx, cfg.hold)

	if cfg.unmapAll && cfg.dmaMiB > 0 {
		size, err := s.unmapDMA(dmaUnmapAll, 0, 0)
		if err != nil {
			return err
		}

		fmt.Printf("device %s: %d MiB unmapped\n", cfg.device, size>>20)
		testagent.Hold(ctx, cfg.hold)
	}

	return nil
}

func main() {
	var cfg config

	flag.StringVar(&cfg.device, "device", "", "PCI address of a QEMU edu (MSI) or igb (MSI-X) device bound to vfio-pci")
	flag.IntVar(&cfg.interrupts, "interrupts", 100, "number of interrupts to raise on each vector in use")
	flag.IntVar(&cfg.dmaMiB, "dma", 4, "MiB to keep mapped for DMA")
	flag.DurationVar(&cfg.hold, "hold", 10*time.Second, "how long to keep the device open after the work")
	flag.BoolVar(&cfg.rearm, "rearm", false, "disable and enable interrupts with the same eventfds half way")
	flag.BoolVar(&cfg.updateVaddr, "update-vaddr", false, "update the vaddr of the mapping, it must not change the mapped size")
	flag.BoolVar(&cfg.unmapAll, "unmap-all", false, "unmap all DMA memory after the hold and hold again")
	flag.BoolVar(&cfg.cdev, "cdev", false, "open the VFIO character device of the PCI device with iommufd")
	flag.StringVar(&cfg.agent, "agent", "", "path of the agent binary, start it after the setup and check its metrics")
	flag.Parse()

	if err := cfg.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	work := run
	if cfg.agent != "" {
		work = checkAgent
	}
	if err := work(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
