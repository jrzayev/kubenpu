package vfio

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type device_key -type vfio_file -type vfio_mapping -type vfio_pci_address -type vfio_interrupt_key -type vfio_interrupt_count -target amd64 -cflags "-I../../bpf" bpf ../../bpf/vfio.bpf.c
