#include "vmlinux.h"
#include "job.h"
#include <bpf/bpf_helpers.h>

#define ACCEL_MAJOR	261
#define EVENT_NAME_LEN	8

char LICENSE[] SEC("license") = "GPL";

struct ivpu_device {
  struct drm_device drm;
} __attribute__((preserve_access_index));

struct ivpu_job {
  struct ivpu_device *vdev;
} __attribute__((preserve_access_index));

static __always_inline bool is_submit(const char *name) {
  return name[0] == 's' && name[1] == 'u' && name[2] == 'b' && name[3] == 'm' &&
         name[4] == 'i' && name[5] == 't' && name[6] == 0;
}

static __always_inline bool is_done(const char *name) {
  return name[0] == 'd' && name[1] == 'o' && name[2] == 'n' && name[3] == 'e' && name[4] == 0;
}

static __always_inline int job_minor(struct ivpu_job *job, __u32 *minor) {
  struct ivpu_device *vdev = NULL;
  struct drm_minor *accel = NULL;
  int index = 0;

  if (read_kernel(&vdev, &job->vdev) || !vdev) {
    return -1;
  }

  if (read_kernel(&accel, &vdev->drm.accel) || !accel) {
    return -1;
  }

  if (read_kernel(&index, &accel->index)) {
    return -1;
  }

  *minor = index;
  return 0;
}

SEC("raw_tracepoint/job")
int kubenpu_ivpu_job(struct bpf_raw_tracepoint_args *ctx) {
  const char *event = (const char *)ctx->args[0];
  struct ivpu_job *job = (struct ivpu_job *)ctx->args[1];
  char name[EVENT_NAME_LEN] = {};
  __u32 minor = 0;

  if (bpf_probe_read_kernel_str(name, sizeof(name), event) < 0) {
    return 0;
  }

  if (is_submit(name)) {
    if (job_minor(job, &minor)) {
      count_dropped();
      return 0;
    }
    job_started((__u64)job, minor);
  } else if (is_done(name)) {
    job_finished((__u64)job, ACCEL_MAJOR);
  }
  return 0;
}
