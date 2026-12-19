#include "vmlinux.h"
#include "common.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES_JOBS	16384
#define MAX_ENTRIES_JOB_EVENTS	(256 * 1024)
#define ACCEL_MAJOR		261
#define EVENT_NAME_LEN		8

#define read_kernel(dst, src) \
  bpf_probe_read_kernel((dst), sizeof(*(dst)), __builtin_preserve_access_index(src))

char LICENSE[] SEC("license") = "GPL";

const struct job_event *unused_job_event __attribute__((unused));

struct ivpu_device {
  struct drm_device drm;
} __attribute__((preserve_access_index));

struct ivpu_job {
  struct ivpu_device *vdev;
} __attribute__((preserve_access_index));

struct job_start {
  __u64  start_ns;
  __u64  cgroup_id;
  __u32  minor;
  __u32  _pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES_JOBS);
  __type(key, __u64);
  __type(value, struct job_start);
} jobs SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, MAX_ENTRIES_JOB_EVENTS);
} job_events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} jobs_dropped SEC(".maps");

static __always_inline void count_dropped(void) {
  __u32 zero = 0;
  __u64 *lost = bpf_map_lookup_elem(&jobs_dropped, &zero);
  if (lost) {
    *lost += 1;
  }
}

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

static __always_inline void job_submitted(struct ivpu_job *job) {
  __u64 key = (__u64)job;
  struct job_start start = {};

  if (job_minor(job, &start.minor)) {
    count_dropped();
    return;
  }

  start.cgroup_id = bpf_get_current_cgroup_id();
  start.start_ns = bpf_ktime_get_ns();

  if (bpf_map_update_elem(&jobs, &key, &start, BPF_ANY)) {
    count_dropped();
  }
}

static __always_inline void job_done(struct ivpu_job *job) {
  __u64 now = bpf_ktime_get_ns();
  __u64 key = (__u64)job;

  struct job_start *start = bpf_map_lookup_elem(&jobs, &key);
  if (!start) {
    return;
  }

  struct job_event *event = bpf_ringbuf_reserve(&job_events, sizeof(struct job_event), 0);
  if (!event) {
    count_dropped();
    bpf_map_delete_elem(&jobs, &key);
    return;
  }

  event->cgroup_id = start->cgroup_id;
  event->duration_ns = now - start->start_ns;
  event->major = ACCEL_MAJOR;
  event->minor = start->minor;
  bpf_ringbuf_submit(event, 0);

  bpf_map_delete_elem(&jobs, &key);
}

SEC("raw_tracepoint/job")
int kubenpu_ivpu_job(struct bpf_raw_tracepoint_args *ctx) {
  const char *event = (const char *)ctx->args[0];
  struct ivpu_job *job = (struct ivpu_job *)ctx->args[1];
  char name[EVENT_NAME_LEN] = {};

  if (bpf_probe_read_kernel_str(name, sizeof(name), event) < 0) {
    return 0;
  }

  if (is_submit(name)) {
    job_submitted(job);
  } else if (is_done(name)) {
    job_done(job);
  }
  return 0;
}
