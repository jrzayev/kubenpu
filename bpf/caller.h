#ifndef KUBENPU_CALLER_H
#define KUBENPU_CALLER_H
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#define MAX_CGROUP_DEPTH	32
#define MAX_UNIT_LEN	256
#define FIELD_EXISTS	2
#define HASH_FACTOR	0x9E3779B97F4A7C15ULL

#define ends_with(name, size, suffix) ({ \
  char end[sizeof(suffix)] __attribute__((aligned(8))) = {}; \
  (size) >= (long)sizeof(end) && !bpf_probe_read_kernel(end, sizeof(end), (name) + (size) - sizeof(end)) && \
    !__builtin_memcmp(end, suffix, sizeof(end)); \
})

const volatile __u8 keep_callers = 0;

struct caller_key {
  __u64  cgroup_id;
  __u32  tgid;
  __u32  _pad;
};

struct caller {
  __u64  comm[2];
  __u8   unit[MAX_UNIT_LEN];
};

struct kernfs_node___old {
  struct kernfs_node *parent;
} __attribute__((preserve_access_index));

static const struct caller new_caller = {};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(map_flags, BPF_F_NO_COMMON_LRU);
  __uint(max_entries, 1);
  __type(key, struct caller_key);
  __type(value, struct caller);
} callers SEC(".maps");

static __always_inline struct kernfs_node *parent_node(struct kernfs_node *node) {
  struct kernfs_node *parent = NULL;

  if (__builtin_preserve_field_info(node->__parent, FIELD_EXISTS)) {
    bpf_probe_read_kernel(&parent, sizeof(parent), &node->__parent);
  } else {
    bpf_probe_read_kernel(&parent, sizeof(parent), &((struct kernfs_node___old *)node)->parent);
  }

  return parent;
}

static __noinline int read_unit(struct task_struct *task, struct caller *caller) {
  struct kernfs_node *node = task->cgroups->dfl_cgrp->kn;

  for (int i = 0; node && i < MAX_CGROUP_DEPTH; i++) {
    const char *name = NULL;

    bpf_probe_read_kernel(&name, sizeof(name), &node->name);
    long size = bpf_probe_read_kernel_str(caller->unit, sizeof(caller->unit), name);
    if (ends_with(name, size, ".service") || ends_with(name, size, ".scope")) {
      return 0;
    }
    node = parent_node(node);
  }

  caller->unit[0] = 0;
  return 0;
}

static __always_inline __u32 keep_caller(__u64 cgroup_id) {
  if (!keep_callers) {
    return 0;
  }

  struct task_struct *task = bpf_get_current_task_btf();
  struct caller_key key = {.cgroup_id = cgroup_id, .tgid = bpf_get_current_pid_tgid() >> 32};
  __u64 comm[2] = {};

  struct caller *caller = bpf_map_lookup_elem(&callers, &key);
  if (!caller) {
    bpf_map_update_elem(&callers, &key, &new_caller, BPF_NOEXIST);
    caller = bpf_map_lookup_elem(&callers, &key);
    if (caller) {
      read_unit(task, caller);
    }
  }

  bpf_probe_read_kernel(comm, sizeof(comm), task->group_leader->comm);
  if (caller && (caller->comm[0] != comm[0] || caller->comm[1] != comm[1])) {
    caller->comm[0] = comm[0];
    caller->comm[1] = comm[1];
  }

  return ((comm[0] ^ comm[1] * HASH_FACTOR) * HASH_FACTOR) >> 32;
}

#endif
