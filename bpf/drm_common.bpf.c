//
// Created by Javid Rzayev on 10.08.26.
//

#include "vmlinux.h"
#include "common.h"
#include "caller.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES_IOCTLS	640 // Avg 10 or 15 vendors so 640 (20 * 32) will be enough
#define MAX_ENTRIES_EVENTS	(2 * 1024 * 1024)
#define IOC_SIZESHIFT		16
#define IOC_SIZEMASK		0x3FFF

char LICENSE[] SEC("license") = "GPL";

const struct event *unused_event __attribute__((unused));

const volatile __u8 trace_all = 0;

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_DEVICES);
  __type(key, struct device_key);
  __type(value, __u32);
} devices SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_IOCTLS);
  __type(key, struct ioctl_key);
  __type(value, struct ioctl_desc);
} ioctls SEC(".maps");

struct call {
  __u64  timestamp;
  __u64  start_ns;
  __u64  cgroup_id;
  __u64  alloc_bytes;
  __u32  cmd;
  __u32  minor;
  __u16  major;
  __u8   kind;
  __u8   active;
  __u32  comm_hash;
};

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct call);
} inflight SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, MAX_ENTRIES_EVENTS);
} events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} dropped SEC(".maps");

static __always_inline void count_dropped(void) {
  __u32 zero = 0;
  __u64 *lost = bpf_map_lookup_elem(&dropped, &zero);
  if (lost) {
    *lost += 1;
  }
}

static __always_inline __u64 read_alloc_bytes(const struct ioctl_desc *desc, __u32 cmd, unsigned long arg) {
  __u32 arg_size = (cmd >> IOC_SIZESHIFT) & IOC_SIZEMASK;
  __u32 off = desc->size_off;
  __u64 size = 0;

  if (!desc->has_size || off + sizeof(size) > arg_size) {
    return 0;
  }

  if (bpf_probe_read_user(&size, sizeof(size), (const void *)(arg + off))) {
    return 0;
  }

  return size;
}

SEC("fentry/drm_ioctl")
int BPF_PROG(kubenpu_ioctl, struct file *filp, unsigned int cmd, unsigned long arg) {
  __u64 rdev = filp->f_inode->i_rdev;
  __u32 minor = rdev & 0xFFFFF;
  __u32 major = rdev >> 20;

  struct device_key dkey = {.major = major, .minor = minor};

  __u32 *devices_data = bpf_map_lookup_elem(&devices, &dkey);
  if (!devices_data) {
    return 0;
  }

  __u32 nr = cmd & 0xFF;

  struct ioctl_key ikey = {.vendor_id = *devices_data, .nr = nr};
  __u8 kind = KindUnknown;
  __u64 alloc_bytes = 0;

  struct ioctl_desc *desc = bpf_map_lookup_elem(&ioctls, &ikey);
  if (desc) {
    kind = desc->kind;
    alloc_bytes = read_alloc_bytes(desc, cmd, arg);
  } else if (!trace_all) {
    return 0;
  }

  struct call *call = bpf_task_storage_get(&inflight, bpf_get_current_task_btf(), NULL,
                                           BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!call) {
    count_dropped();
    return 0;
  }

  __u64 cgroup_id = bpf_get_current_cgroup_id();

  call->timestamp = bpf_ktime_get_tai_ns();
  call->comm_hash = keep_caller(cgroup_id, call->cgroup_id);
  call->cgroup_id = cgroup_id;
  call->alloc_bytes = alloc_bytes;
  call->cmd = cmd;
  call->minor = minor;
  call->major = major;
  call->kind = kind;
  call->active = 1;
  call->start_ns = bpf_ktime_get_ns();
  return 0;
}

SEC("fexit/drm_ioctl")
int BPF_PROG(kubenpu_ioctl_exit, struct file *filp, unsigned int cmd, unsigned long arg, long ret) {
  __u64 now = bpf_ktime_get_ns();

  struct call *call = bpf_task_storage_get(&inflight, bpf_get_current_task_btf(), NULL, 0);
  if (!call || !call->active) {
    return 0;
  }
  call->active = 0;

  struct event *event = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);
  if (!event) {
    count_dropped();
    return 0;
  }

  event->timestamp = call->timestamp;
  event->cgroup_id = call->cgroup_id;
  event->duration_ns = now - call->start_ns;
  event->alloc_bytes = ret < 0 ? 0 : call->alloc_bytes;
  event->tgid = bpf_get_current_pid_tgid() >> 32;
  event->cmd = call->cmd;
  event->minor = call->minor;
  event->ret = ret;
  event->major = call->major;
  event->kind = call->kind;
  event->_pad = 0;
  event->comm_hash = call->comm_hash;
  bpf_ringbuf_submit(event, 0);
  return 0;
}
