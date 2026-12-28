#ifndef KUBENPU_JOB_H
#define KUBENPU_JOB_H
#include "vmlinux.h"
#include "common.h"
#include <bpf/bpf_helpers.h>

#define MAX_ENTRIES_JOBS	16384
#define MAX_ENTRIES_JOB_EVENTS	(256 * 1024)

#define read_kernel(dst, src) \
  bpf_probe_read_kernel((dst), sizeof(*(dst)), __builtin_preserve_access_index(src))

const struct job_event *unused_job_event __attribute__((unused));

struct job_start {
  __u64  start_ns;
  __u64  cgroup_id;
  __u32  minor;
  __u32  tgid;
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

static __always_inline void job_started(__u64 key, __u32 minor) {
  struct job_start start = {};

  start.minor = minor;
  start.tgid = bpf_get_current_pid_tgid() >> 32;
  start.cgroup_id = bpf_get_current_cgroup_id();
  start.start_ns = bpf_ktime_get_ns();

  if (bpf_map_update_elem(&jobs, &key, &start, BPF_ANY)) {
    count_dropped();
  }
}

static __always_inline void job_finished(__u64 key, __u32 major) {
  __u64 now = bpf_ktime_get_ns();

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
  event->major = major;
  event->minor = start->minor;
  event->tgid = start->tgid;
  event->_pad = 0;
  bpf_ringbuf_submit(event, 0);

  bpf_map_delete_elem(&jobs, &key);
}

#endif
