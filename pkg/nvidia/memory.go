package nvidia

import (
	"errors"
	"fmt"
	"log"

	"github.com/cilium/ebpf"
	"github.com/jrzayev/kubenpu/pkg/openfiles"
	"golang.org/x/sys/unix"
)

const (
	readBatchSize  = 1024
	maxObjectDepth = 16
)

type Unknown uint32

const (
	Known Unknown = iota
	UnknownStartedBefore
	UnknownClient
	UnknownCallLost
	UnknownOpenedBefore
)

var ErrMemoryNotTracked = errors.New("GPU memory is not tracked")

type Process struct {
	CgroupID uint64
	TGID     uint32
}

type AllocationID struct {
	Client    uint32
	Object    uint32
	CreatedNs uint64
}

type Allocation struct {
	ID      AllocationID
	Process Process
	Bytes   uint64
}

type Memory struct {
	Processes   map[Process]Unknown
	Allocations []Allocation
}

type memoryState struct {
	objects   map[bpfNvidiaObjectKey]bpfNvidiaObject
	clients   map[uint32]bpfNvidiaClient
	files     map[uint64]bpfNvidiaFile
	processes map[uint32]bpfNvidiaProcess
}

func (u Unknown) String() string {
	switch u {
	case Known:
		return "known"
	case UnknownStartedBefore:
		return "its container started before the agent"
	case UnknownClient:
		return "it uses a client that the agent does not know"
	case UnknownOpenedBefore:
		return "it opened the device before the agent started"
	}

	return "one of its calls was lost"
}

func Allocated[O comparable](memory Memory, owner func(process Process) (O, bool)) map[O]uint64 {
	allocations := make(map[O]map[AllocationID]uint64)
	for process := range memory.Processes {
		if o, ok := owner(process); ok {
			allocations[o] = make(map[AllocationID]uint64)
		}
	}

	for _, allocation := range memory.Allocations {
		if _, ok := memory.Processes[allocation.Process]; !ok {
			continue
		}
		if o, ok := owner(allocation.Process); ok {
			allocations[o][allocation.ID] = allocation.Bytes
		}
	}

	for process, reason := range memory.Processes {
		if o, ok := owner(process); ok && reason != Known {
			delete(allocations, o)
		}
	}

	allocated := make(map[O]uint64, len(allocations))
	for o, sizes := range allocations {
		var total uint64
		for _, size := range sizes {
			total += size
		}
		allocated[o] = total
	}

	return allocated
}

func readMap[K comparable, V any](m *ebpf.Map) (map[K]V, error) {
	entries := make(map[K]V)
	keys := make([]K, readBatchSize)
	values := make([]V, readBatchSize)

	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookup(&cursor, keys, values, nil)
		last := errors.Is(err, ebpf.ErrKeyNotExist)
		if err != nil && !last {
			return nil, fmt.Errorf("failed to read %s: %w", m, err)
		}

		for i := range n {
			entries[keys[i]] = values[i]
		}
		if last {
			return entries, nil
		}
	}
}

func deleteEntry[K comparable, V comparable](m *ebpf.Map, key K, value V) error {
	var last V

	err := m.LookupAndDelete(&key, &last)
	if errors.Is(err, ebpf.ErrKeyNotExist) || (err == nil && last == value) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to delete from %s: %w", m, err)
	}

	err = m.Update(&key, &last, ebpf.UpdateNoExist)
	if err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
		return fmt.Errorf("failed to restore %s: %w", m, err)
	}

	return nil
}

func (t *Tracer) readMemory() (memoryState, error) {
	var s memoryState
	var err error

	if s.objects, err = readMap[bpfNvidiaObjectKey, bpfNvidiaObject](t.objs.NvidiaObjects); err != nil {
		return memoryState{}, err
	}
	if s.clients, err = readMap[uint32, bpfNvidiaClient](t.objs.NvidiaClients); err != nil {
		return memoryState{}, err
	}
	if s.files, err = readMap[uint64, bpfNvidiaFile](t.objs.NvidiaFiles); err != nil {
		return memoryState{}, err
	}
	if s.processes, err = readMap[uint32, bpfNvidiaProcess](t.objs.NvidiaProcesses); err != nil {
		return memoryState{}, err
	}

	return s, nil
}

func (s memoryState) clientAlive(handle uint32, createdNs uint64) bool {
	client, ok := s.clients[handle]
	if !ok || client.CreatedNs != createdNs {
		return false
	}

	file, ok := s.files[client.File]
	if !ok || file.CreatedNs != client.FileCreatedNs {
		return false
	}

	process, ok := s.processes[client.Tgid]
	return ok && process.StartNs == client.ProcessStartNs
}

func (s memoryState) objectAlive(key bpfNvidiaObjectKey, object bpfNvidiaObject) bool {
	for range maxObjectDepth {
		if object.Parent == 0 {
			return object.ParentCreatedNs == key.ClientCreatedNs && s.clientAlive(key.Client, key.ClientCreatedNs)
		}

		key.Object = object.Parent
		parent, ok := s.objects[key]
		if !ok || parent.CreatedNs != object.ParentCreatedNs {
			return false
		}
		object = parent
	}

	return false
}

func (s memoryState) memory() Memory {
	m := Memory{Processes: make(map[Process]Unknown, len(s.processes))}

	for tgid, process := range s.processes {
		m.Processes[Process{CgroupID: process.CgroupId, TGID: tgid}] = Unknown(process.Unknown)
	}

	for _, file := range s.files {
		if file.Old != 0 {
			m.Processes[Process{CgroupID: file.CgroupId, TGID: file.Tgid}] = UnknownOpenedBefore
		}
	}

	for key, object := range s.objects {
		if object.MemoryCreatedNs == 0 || !s.objectAlive(key, object) {
			continue
		}

		client := s.clients[key.Client]
		m.Allocations = append(m.Allocations, Allocation{
			ID: AllocationID{
				Client:    object.MemoryClient,
				Object:    object.MemoryObject,
				CreatedNs: object.MemoryCreatedNs,
			},
			Process: Process{CgroupID: s.processes[client.Tgid].CgroupId, TGID: client.Tgid},
			Bytes:   object.Size,
		})
	}

	return m
}

func (t *Tracer) deleteDead(s memoryState, readNs uint64) error {
	var errs []error

	for key, object := range s.objects {
		if object.CreatedNs < readNs && !s.objectAlive(key, object) {
			errs = append(errs, deleteEntry(t.objs.NvidiaObjects, key, object))
		}
	}

	for handle, client := range s.clients {
		if client.CreatedNs < readNs && !s.clientAlive(handle, client.CreatedNs) {
			errs = append(errs, deleteEntry(t.objs.NvidiaClients, handle, client))
		}
	}

	return errors.Join(errs...)
}

func (t *Tracer) tracksMemory() bool {
	for _, m := range t.modules {
		if m.hooks != nil && m.hooks.tracksRelease() {
			return true
		}
	}

	return false
}

func (t *Tracer) Memory() (Memory, error) {
	if !t.tracksMemory() {
		return Memory{}, ErrMemoryNotTracked
	}

	readNs, err := clockNs(unix.CLOCK_MONOTONIC)
	if err != nil {
		return Memory{}, err
	}

	s, err := t.readMemory()
	if err != nil {
		return Memory{}, err
	}

	return s.memory(), t.deleteDead(s, readNs)
}

func (t *Tracer) clearMemory() error {
	s, err := t.readMemory()
	if err != nil {
		return err
	}

	var errs []error
	for key, object := range s.objects {
		errs = append(errs, deleteEntry(t.objs.NvidiaObjects, key, object))
	}
	for handle, client := range s.clients {
		errs = append(errs, deleteEntry(t.objs.NvidiaClients, handle, client))
	}
	for key, file := range s.files {
		errs = append(errs, deleteEntry(t.objs.NvidiaFiles, key, file))
	}
	for tgid, process := range s.processes {
		errs = append(errs, deleteEntry(t.objs.NvidiaProcesses, tgid, process))
	}

	return errors.Join(errs...)
}

func (t *Tracer) seed() error {
	holders, err := t.opts.Snapshot()
	if err != nil {
		log.Printf("nvidia: devices open before the hooks not available, GPU memory of older containers is unknown: %v", err)
		return t.setKnownSince()
	}

	added := make(map[uint64]bpfNvidiaFile)
	for _, holder := range holders {
		file := bpfNvidiaFile{CgroupId: holder.CgroupID, Tgid: holder.TGID, Old: 1}

		err = t.objs.NvidiaFiles.Update(&holder.File, &file, ebpf.UpdateNoExist)
		if errors.Is(err, ebpf.ErrKeyExist) {
			continue
		}
		if err != nil {
			return errors.Join(fmt.Errorf("failed to add open nvidia device: %w", err), t.setKnownSince())
		}
		added[holder.File] = file
	}
	if len(added) == 0 {
		return nil
	}

	if holders, err = t.opts.Snapshot(); err != nil {
		return fmt.Errorf("failed to read open nvidia devices again: %w", err)
	}

	return t.deleteClosed(added, holders)
}

func (t *Tracer) deleteClosed(added map[uint64]bpfNvidiaFile, holders []openfiles.Holder) error {
	for _, holder := range holders {
		delete(added, holder.File)
	}

	var errs []error
	for key, file := range added {
		errs = append(errs, deleteEntry(t.objs.NvidiaFiles, key, file))
	}

	return errors.Join(errs...)
}

func (t *Tracer) setKnownSince() error {
	now, err := clockNs(unix.CLOCK_BOOTTIME)
	if err != nil {
		return err
	}

	t.settings.KnownSinceNs = now
	return t.updateSettings()
}
