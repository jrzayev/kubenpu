#include "vmlinux.h"
#include "job.h"
#include <bpf/bpf_helpers.h>

#define ACCEL_MAJOR	261
#define DRIVER_NAME_LEN	16

char LICENSE[] SEC("license") = "GPL";

const volatile __u32 npu_minor = 0;
const char npu_driver[] = "intel_vpu";

struct dma_fence_args {
  __u64  common;
  __u32  driver;
  __u32  timeline;
  __u32  context;
  __u32  seqno;
};

static __always_inline __u64 fence_key(struct dma_fence_args *args) {
  return ((__u64)args->context << 32) + args->seqno;
}

SEC("tracepoint/dma_fence/dma_fence_init")
int kubenpu_ivpu_fence_init(struct dma_fence_args *args) {
  char name[DRIVER_NAME_LEN] = {};

  if (bpf_probe_read_kernel_str(name, sizeof(name), (void *)args + (args->driver & 0xFFFF)) < 0) {
    return 0;
  }

  if (bpf_strncmp(name, sizeof(name), npu_driver) != 0) {
    return 0;
  }

  job_started(fence_key(args), npu_minor);
  return 0;
}

SEC("tracepoint/dma_fence/dma_fence_signaled")
int kubenpu_ivpu_fence_signaled(struct dma_fence_args *args) {
  job_finished(fence_key(args), ACCEL_MAJOR);
  return 0;
}

SEC("tracepoint/dma_fence/dma_fence_destroy")
int kubenpu_ivpu_fence_destroy(struct dma_fence_args *args) {
  __u64 key = fence_key(args);

  bpf_map_delete_elem(&jobs, &key);
  return 0;
}
