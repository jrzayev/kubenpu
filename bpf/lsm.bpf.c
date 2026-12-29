#include "vmlinux.h"
#include "common.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES_LSM_DEVICES	256
#define MAX_ENTRIES_PODS	4096
#define MAX_ENTRIES_KUBEPODS	8
#define MAX_ENTRIES_ACCESS_EVENTS	(256 * 1024)
#define MAX_CGROUP_LEVEL	10
#define S_IFMT	0170000
#define S_IFCHR	0020000
#define EPERM	1

char LICENSE[] SEC("license") = "GPL";

enum access_verdict {
  ACCESS_ALLOW = 1,
  ACCESS_DENY = 2,
};

const struct access_event *unused_access_event __attribute__((unused));
const enum access_verdict *unused_access_verdict __attribute__((unused));

const volatile __u8 enforce = 0;
const volatile __u8 unknown_verdict = ACCESS_DENY;

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_LSM_DEVICES);
  __type(key, struct device_key);
  __type(value, __u8);
} devices SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_PODS);
  __type(key, __u64);
  __type(value, __u8);
} pods SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_KUBEPODS);
  __type(key, __u64);
  __type(value, __u8);
} kubepods SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, MAX_ENTRIES_ACCESS_EVENTS);
} access_events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} access_dropped SEC(".maps");

static __always_inline void count_dropped(void) {
  __u32 zero = 0;
  __u64 *lost = bpf_map_lookup_elem(&access_dropped, &zero);
  if (lost) {
    *lost += 1;
  }
}

static __always_inline __u8 current_verdict(__u64 *pod_cgroup_id) {
  bool in_kubepods = false;

  for (int level = 1; level <= MAX_CGROUP_LEVEL; level++) {
    __u64 id = bpf_get_current_ancestor_cgroup_id(level);
    if (!id) {
      break;
    }

    __u8 *verdict = bpf_map_lookup_elem(&pods, &id);
    if (verdict) {
      *pod_cgroup_id = id;
      return *verdict;
    }

    if (bpf_map_lookup_elem(&kubepods, &id)) {
      in_kubepods = true;
    }
  }

  return in_kubepods ? unknown_verdict : ACCESS_ALLOW;
}

SEC("lsm/file_open")
int BPF_PROG(kubenpu_file_open, struct file *file, int ret) {
  if (ret != 0) {
    return ret;
  }

  struct inode *inode = file->f_inode;
  if ((inode->i_mode & S_IFMT) != S_IFCHR) {
    return 0;
  }

  __u64 rdev = inode->i_rdev;
  struct device_key key = {.major = rdev >> 20, .minor = rdev & 0xFFFFF};

  if (!bpf_map_lookup_elem(&devices, &key)) {
    return 0;
  }

  __u64 pod_cgroup_id = 0;
  if (current_verdict(&pod_cgroup_id) != ACCESS_DENY) {
    return 0;
  }

  struct access_event *event = bpf_ringbuf_reserve(&access_events, sizeof(struct access_event), 0);
  if (event) {
    event->cgroup_id = bpf_get_current_cgroup_id();
    event->pod_cgroup_id = pod_cgroup_id;
    event->tgid = bpf_get_current_pid_tgid() >> 32;
    event->major = key.major;
    event->minor = key.minor;
    event->known = pod_cgroup_id != 0;
    __builtin_memset(event->_pad, 0, sizeof(event->_pad));
    bpf_ringbuf_submit(event, 0);
  } else {
    count_dropped();
  }

  return enforce ? -EPERM : 0;
}
