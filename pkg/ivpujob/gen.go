package ivpujob

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type job_event -target amd64 -cflags "-I../../bpf" bpf ../../bpf/ivpu_job.bpf.c
