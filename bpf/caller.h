#ifndef KUBENPU_CALLER_H
#define KUBENPU_CALLER_H
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#define MAX_CGROUP_DEPTH	32
#define MAX_NAME_LEN	256
#define MAX_PATH_LEN	768
#define FIELD_EXISTS	2
#define HASH_FACTOR	0x9E3779B97F4A7C15ULL

#define ends_with(name, size, suffix) ({ \
  char end[sizeof(suffix)] __attribute__((aligned(8))) = {}; \
  (size) >= (long)sizeof(end) && !bpf_probe_read_kernel(end, sizeof(end), (name) + (size) - sizeof(end)) && \
    !__builtin_memcmp(end, suffix, sizeof(end)); \
})

const volatile __u8 keep_callers = 0;
const volatile __u64 cgroup_root = 0;

struct caller_key {
  __u64  cgroup_id;
  __u32  tgid;
  __u32  _pad;
};

struct caller {
  __u64  comm[2];
  __u8   unit[MAX_NAME_LEN];
};

struct cgroup_path {
  __u32  size;
  __u8   names[MAX_PATH_LEN];
};

struct kernfs_node___old {
  struct kernfs_node *parent;
} __attribute__((preserve_access_index));

static const struct caller new_caller = {};
static const struct cgroup_path new_path = {};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(map_flags, BPF_F_NO_COMMON_LRU);
  __uint(max_entries, 1);
  __type(key, struct caller_key);
  __type(value, struct caller);
} callers SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(map_flags, BPF_F_NO_COMMON_LRU);
  __uint(max_entries, 1);
  __type(key, __u64);
  __type(value, struct cgroup_path);
} cgroup_paths SEC(".maps");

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

static __noinline int read_path(struct task_struct *task, __u64 cgroup_id, struct cgroup_path *path) {
  struct kernfs_node *node = task->cgroups->dfl_cgrp->kn;
  __u32 size = 0;

  if (node->id != cgroup_id) {
    return 0;
  }

  for (int i = 0; node && i < MAX_CGROUP_DEPTH; i++) {
    const char *name = NULL;
    __u64 id = 0;

    bpf_probe_read_kernel(&id, sizeof(id), &node->id);
    if (id == cgroup_root) {
      path->size = size;
      return 0;
    }
    if (size > MAX_PATH_LEN - MAX_NAME_LEN) {
      return 0;
    }

    bpf_probe_read_kernel(&name, sizeof(name), &node->name);
    long length = bpf_probe_read_kernel_str(path->names + size, MAX_NAME_LEN, name);
    if (length <= 0 || length >= MAX_NAME_LEN) {
      return 0;
    }
    size += length;
    node = parent_node(node);
  }

  return 0;
}

static __always_inline void keep_path(__u64 cgroup_id) {
  struct cgroup_path *path = bpf_map_lookup_elem(&cgroup_paths, &cgroup_id);
  if (!path) {
    bpf_map_update_elem(&cgroup_paths, &cgroup_id, &new_path, BPF_NOEXIST);
    path = bpf_map_lookup_elem(&cgroup_paths, &cgroup_id);
  }
  if (path && !path->size) {
    read_path(bpf_get_current_task_btf(), cgroup_id, path);
  }
}

static __always_inline __u32 keep_caller(__u64 cgroup_id, __u64 last_cgroup_id) {
  if (!keep_callers) {
    if (cgroup_root && cgroup_id != last_cgroup_id) {
      keep_path(cgroup_id);
    }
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
