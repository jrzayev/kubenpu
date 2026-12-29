package lsm

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type access_event -type access_verdict -type device_key -target amd64 -cflags "-I../../bpf" bpf ../../bpf/lsm.bpf.c
