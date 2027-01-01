//
// Created by Javid Rzayev on 10.08.26.
//

#ifndef KUBENPU_COMMON_H
#define KUBENPU_COMMON_H
#include "vmlinux.h"

#define KindUnknown 0
#define KindSubmit 1
#define KindAlloc 2
#define KindWait 3

#define MAX_ENTRIES_DEVICES 1024

struct device_key {
  __u32  major;
  __u32  minor;
};

struct ioctl_key {
  __u32  vendor_id;
  __u32  nr;
};

struct ioctl_desc {
  __u8   kind;
  __u8   has_size;
  __u16  size_off;
};

struct event {
  __u64  timestamp;
  __u64  cgroup_id;
  __u64  duration_ns;
  __u64  alloc_bytes;
  __u32  tgid;
  __u32  cmd;
  __u32  minor;
  __s32  ret;
  __u16  major;
  __u8   kind;
  __u8   _pad;
  __u32  comm_hash;
};

struct job_event {
  __u64  cgroup_id;
  __u64  duration_ns;
  __u32  major;
  __u32  minor;
  __u32  tgid;
  __u32  _pad;
};

struct open_file {
  __u64  file;
  __u64  cgroup_id;
  __u32  tgid;
  __u32  major;
  __u32  minor;
  __u32  _pad;
};

struct access_event {
  __u64  cgroup_id;
  __u64  pod_cgroup_id;
  __u32  tgid;
  __u32  major;
  __u32  minor;
  __u8   known;
  __u8   _pad[3];
};

#endif // KUBENPU_COMMON_H
