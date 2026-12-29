package nvidia

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type event -type nvidia_settings -type nvidia_file -type nvidia_process -type nvidia_client -type nvidia_object_key -type nvidia_object -target amd64 -cflags "-I../../bpf" bpf ../../bpf/nvidia.bpf.c
