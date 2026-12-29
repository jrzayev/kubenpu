#include "vmlinux.h"
#include "common.h"
#include <bpf/bpf_helpers.h>

#define MAX_ENTRIES_OPEN_DEVICES	256
#define S_IFMT	0170000
#define S_IFCHR	0020000

char LICENSE[] SEC("license") = "GPL";

const struct open_file *unused_open_file __attribute__((unused));

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_OPEN_DEVICES);
  __type(key, struct device_key);
  __type(value, __u8);
} open_devices SEC(".maps");

SEC("iter/task_file")
int kubenpu_open_files(struct bpf_iter__task_file *ctx) {
  struct task_struct *task = ctx->task;
  struct file *file = ctx->file;

  if (!task || !file) {
    return 0;
  }

  struct inode *inode = file->f_inode;
  if ((inode->i_mode & S_IFMT) != S_IFCHR) {
    return 0;
  }

  __u64 rdev = inode->i_rdev;
  struct device_key key = {.major = rdev >> 20, .minor = rdev & 0xFFFFF};

  if (!bpf_map_lookup_elem(&open_devices, &key)) {
    return 0;
  }

  struct open_file out = {};
  out.file = (__u64)file;
  out.cgroup_id = task->cgroups->dfl_cgrp->kn->id;
  out.tgid = task->tgid;
  out.major = key.major;
  out.minor = key.minor;

  bpf_seq_write(ctx->meta->seq, &out, sizeof(out));
  return 0;
}
