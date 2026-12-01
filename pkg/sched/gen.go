package sched

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type device_key -type ioctl_key -type sched_device -type task_hint -type sched_exit_info -type sched_stat -target amd64 -cflags "-I../../bpf -mcpu=v3" bpf ../../bpf/sched.bpf.c
