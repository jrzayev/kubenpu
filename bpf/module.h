#ifndef KUBENPU_MODULE_H
#define KUBENPU_MODULE_H
#include "vmlinux.h"
#include "common.h"
#include "caller.h"
#include <bpf/bpf_helpers.h>

#define MAX_ENTRIES_MODULE_EVENTS	(2 * 1024 * 1024)
#define MAX_HANDLERS	2
#define MAX_HANDOVER_NS	1000000000ULL

#define HOOK_NONE	0
#define HOOK_FENTRY	1
#define HOOK_KPROBE	2

#define COUNTER_DROPPED	0
#define COUNTER_UNREADABLE	1
#define COUNTER_MISSED	2
#define MAX_COUNTERS	3

#define JOIN_NAME(prefix, name)	prefix##_##name
#define MODULE_NAME(prefix, name)	JOIN_NAME(prefix, name)

#define module_config	MODULE_NAME(MODULE, config)
#define module_calls	MODULE_NAME(MODULE, calls)
#define module_events	MODULE_NAME(MODULE, events)
#define module_counters	MODULE_NAME(MODULE, counters)

const struct event *unused_event __attribute__((unused));

struct module_settings {
  __u64  known_since_ns;
  __u32  hooks[MAX_HANDLERS];
};

struct module_call {
  __u64  timestamp;
  __u64  start_ns;
  __u64  cgroup_id;
  __u64  file;
  __u64  arg;
  __u64  switches;
  __u32  cmd;
  __u32  minor;
  __u32  comm_hash;
  __u16  major;
  __u8   hook;
  __u8   handler;
  __u8   active;
  __u8   _pad[7];
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct module_settings);
} module_config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct module_call);
} module_calls SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, MAX_ENTRIES_MODULE_EVENTS);
} module_events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, MAX_COUNTERS);
  __type(key, __u32);
  __type(value, __u64);
} module_counters SEC(".maps");

static __always_inline __u8 call_finished(const struct module_call *call, __u8 handler, long ret, __u64 *alloc_bytes);
static __always_inline void call_lost(const struct module_call *call, __u8 handler);

static __always_inline void count(__u32 counter) {
  __u64 *value = bpf_map_lookup_elem(&module_counters, &counter);
  if (value) {
    *value += 1;
  }
}

static __always_inline __u32 current_tgid(void) {
  return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline __u64 process_start_ns(struct task_struct *task) {
  struct task_struct *leader = NULL;
  __u64 start_ns = 0;

  bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
  bpf_probe_read_kernel(&start_ns, sizeof(start_ns), &leader->start_boottime);
  return start_ns;
}

static __always_inline __u32 active_hook(__u8 handler) {
  __u32 zero = 0;

  struct module_settings *settings = bpf_map_lookup_elem(&module_config, &zero);
  return settings ? settings->hooks[handler] : HOOK_NONE;
}

static __always_inline void set_device(struct module_call *call, struct file *file) {
  struct inode *inode = NULL;
  dev_t rdev = 0;

  bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
  bpf_probe_read_kernel(&rdev, sizeof(rdev), &inode->i_rdev);
  call->major = rdev >> 20;
  call->minor = rdev & 0xFFFFF;
}

static __always_inline int enter(struct file *file, __u32 cmd, __u64 arg, __u8 hook, __u8 handler) {
  __u32 active = active_hook(handler);
  if (active == HOOK_NONE) {
    struct module_call ignored = {.cmd = cmd};

    call_lost(&ignored, handler);
    return 0;
  }
  if (hook == HOOK_KPROBE && active != HOOK_KPROBE) {
    return 0;
  }

  struct task_struct *task = bpf_get_current_task_btf();
  struct module_call *call = bpf_task_storage_get(&module_calls, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!call) {
    return 0;
  }

  __u64 cgroup_id = bpf_get_current_cgroup_id();
  __u32 comm_hash = keep_caller(cgroup_id, call->cgroup_id);
  __u64 start_ns = bpf_ktime_get_ns();
  if (call->active) {
    if (call->hook != hook && call->file == (__u64)file && call->cmd == cmd && call->arg == arg &&
        call->switches == task->nvcsw && start_ns - call->start_ns < MAX_HANDOVER_NS) {
      return 0;
    }

    count(COUNTER_MISSED);
    call_lost(call, call->handler);
  }

  set_device(call, file);
  call->timestamp = bpf_ktime_get_tai_ns();
  call->start_ns = start_ns;
  call->cgroup_id = cgroup_id;
  call->file = (__u64)file;
  call->arg = arg;
  call->switches = task->nvcsw;
  call->cmd = cmd;
  call->comm_hash = comm_hash;
  call->hook = hook;
  call->handler = handler;
  call->active = 1;
  return 0;
}

static __always_inline int leave(long ret, __u8 hook, __u8 handler) {
  __u64 now = bpf_ktime_get_ns();

  struct module_call *call = bpf_task_storage_get(&module_calls, bpf_get_current_task_btf(), NULL, 0);
  if (call && call->hook != hook) {
    return 0;
  }

  if (!call || !call->active) {
    count(COUNTER_MISSED);
    call_lost(NULL, handler);
    return 0;
  }
  call->active = 0;

  struct module_call copy = *call;
  __u64 alloc_bytes = 0;
  __u8 kind = call_finished(&copy, handler, ret, &alloc_bytes);

  struct event *event = bpf_ringbuf_reserve(&module_events, sizeof(struct event), 0);
  if (!event) {
    count(COUNTER_DROPPED);
    return 0;
  }

  event->timestamp = copy.timestamp;
  event->cgroup_id = copy.cgroup_id;
  event->duration_ns = now - copy.start_ns;
  event->alloc_bytes = alloc_bytes;
  event->tgid = current_tgid();
  event->cmd = copy.cmd;
  event->minor = copy.minor;
  event->ret = ret;
  event->major = copy.major;
  event->kind = kind;
  event->_pad = 0;
  event->comm_hash = copy.comm_hash;
  bpf_ringbuf_submit(event, 0);
  return 0;
}

static __always_inline int process_exit(void *processes, struct task_struct *task) {
  __u32 tgid = task->tgid;

  if (task->signal->live.counter == 0) {
    bpf_map_delete_elem(processes, &tgid);
  }

  return 0;
}

#endif
