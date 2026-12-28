package jobtrace

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type job_event -target amd64 -cflags "-I../../bpf" ivpu ../../bpf/ivpu_job.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target amd64 -cflags "-I../../bpf" i915 ../../bpf/i915_job.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target amd64 -cflags "-I../../bpf" ivpuFence ../../bpf/ivpu_fence.bpf.c
