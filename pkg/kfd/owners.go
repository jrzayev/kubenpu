package kfd

import (
	"errors"
	"maps"
	"slices"
)

type Process struct {
	TGID      uint32
	Directory uint64
	CgroupID  uint64
	Known     bool
	Rounds    int
	Usage     Usage
}

type identity struct {
	startNs  uint64
	cgroupID uint64
}

type directory struct {
	inode    uint64
	seenNs   uint64
	cgroupID uint64
	rounds   int
	known    bool
}

type owners struct {
	path        string
	lookup      func(tgid uint32) (identity, bool, error)
	directories map[uint32]directory
}

func newOwners(path string, lookup func(tgid uint32) (identity, bool, error)) *owners {
	return &owners{path: path, lookup: lookup, directories: make(map[uint32]directory)}
}

func (o *owners) read(nowNs uint64) ([]Process, error) {
	tgids, err := listProcesses(o.path)
	if err != nil {
		return nil, err
	}

	processes := make([]Process, 0, len(tgids))
	for _, tgid := range tgids {
		process, perr := o.readProcess(tgid, nowNs)
		if errors.Is(perr, errEnded) {
			continue
		}
		if perr != nil {
			return nil, perr
		}
		processes = append(processes, process)
	}

	maps.DeleteFunc(o.directories, func(tgid uint32, _ directory) bool { return !slices.Contains(tgids, tgid) })

	return processes, nil
}

func (o *owners) readProcess(tgid uint32, nowNs uint64) (Process, error) {
	path := processPath(o.path, tgid)

	dir, err := o.findOwner(path, tgid, nowNs)
	if err != nil {
		return Process{}, err
	}
	o.directories[tgid] = dir

	usage, inode, err := readUsage(path)
	if err != nil {
		return Process{}, err
	}
	if inode != dir.inode {
		return Process{}, errEnded
	}

	return Process{
		TGID:      tgid,
		Directory: inode,
		CgroupID:  dir.cgroupID,
		Known:     dir.known,
		Rounds:    dir.rounds,
		Usage:     usage,
	}, nil
}

func (o *owners) findOwner(path string, tgid uint32, nowNs uint64) (directory, error) {
	inode, err := readInode(path)
	if err != nil {
		return directory{}, err
	}

	dir := o.directories[tgid]
	if dir.inode != inode {
		dir = directory{inode: inode, seenNs: nowNs}
	}
	dir.rounds++
	if dir.known {
		return dir, nil
	}

	process, ok, err := o.lookup(tgid)
	if err != nil {
		return directory{}, err
	}
	if ok && process.startNs <= dir.seenNs {
		dir.cgroupID, dir.known = process.cgroupID, true
	}

	return dir, nil
}

func (o *owners) inodes() (map[uint32]uint64, error) {
	tgids, err := listProcesses(o.path)
	if err != nil {
		return nil, err
	}

	inodes := make(map[uint32]uint64, len(tgids))
	for _, tgid := range tgids {
		inode, ierr := readInode(processPath(o.path, tgid))
		if errors.Is(ierr, errEnded) {
			continue
		}
		if ierr != nil {
			return nil, ierr
		}
		inodes[tgid] = inode
	}

	return inodes, nil
}

func (o *owners) set(tgid uint32, inode, cgroupID uint64) {
	o.directories[tgid] = directory{inode: inode, cgroupID: cgroupID, known: true}
}
