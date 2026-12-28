package openfiles

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type open_file -type device_key -target amd64 -cflags "-I../../bpf" bpf ../../bpf/open_files.bpf.c
