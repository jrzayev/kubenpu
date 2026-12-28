#include "vmlinux.h"
#include "job.h"
#include <bpf/bpf_helpers.h>

#define DRM_MAJOR	226
#define PF_KTHREAD	0x00200000

char LICENSE[] SEC("license") = "GPL";

struct drm_i915_private {
  struct drm_device drm;
} __attribute__((preserve_access_index));

struct i915_request {
  struct dma_fence fence;
  struct drm_i915_private *i915;
} __attribute__((preserve_access_index));

static __always_inline int request_minor(struct i915_request *rq, __u32 *minor) {
  struct drm_i915_private *i915 = NULL;
  struct drm_minor *primary = NULL;
  int index = 0;

  if (read_kernel(&i915, &rq->i915) || !i915) {
    return -1;
  }

  if (read_kernel(&primary, &i915->drm.primary) || !primary) {
    return -1;
  }

  if (read_kernel(&index, &primary->index)) {
    return -1;
  }

  *minor = index;
  return 0;
}

SEC("raw_tracepoint/i915_request_add")
int kubenpu_i915_request_add(struct bpf_raw_tracepoint_args *ctx) {
  struct i915_request *rq = (struct i915_request *)ctx->args[0];
  struct task_struct *task = bpf_get_current_task_btf();
  __u32 minor = 0;

  if (task->flags & PF_KTHREAD) {
    return 0;
  }

  if (request_minor(rq, &minor)) {
    count_dropped();
    return 0;
  }

  job_started((__u64)__builtin_preserve_access_index(&rq->fence), minor);
  return 0;
}

SEC("raw_tracepoint/dma_fence_signaled")
int kubenpu_i915_fence_signaled(struct bpf_raw_tracepoint_args *ctx) {
  job_finished(ctx->args[0], DRM_MAJOR);
  return 0;
}
