package kfd

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type module_settings -type kfd_process -target amd64 -cflags "-I../../bpf" bpf ../../bpf/kfd.bpf.c
