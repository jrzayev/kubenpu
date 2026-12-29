#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MODULE	kfd
#include "module.h"

#define MAX_ENTRIES_KFD_PROCESSES	4096

#define HANDLER_KFD	0

#define EBADF	9

#define KFD_IOC_WAIT_EVENTS	0x0C
#define KFD_IOC_ALLOC_MEMORY_OF_GPU	0x16

#define KFD_IOC_ALLOC_MEM_FLAGS_VRAM	(1 << 0)
#define KFD_IOC_ALLOC_MEM_FLAGS_AQL_QUEUE_MEM	(1 << 27)

char LICENSE[] SEC("license") = "GPL";

struct kfd_process {
  __u64  start_ns;
  __u64  cgroup_id;
};

struct kfd_alloc {
  __u64  va_addr;
  __u64  size;
  __u64  handle;
  __u64  mmap_offset;
  __u32  gpu_id;
  __u32  flags;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_KFD_PROCESSES);
  __type(key, __u32);
  __type(value, struct kfd_process);
} kfd_processes SEC(".maps");

static __always_inline void add_process(void) {
  __u32 tgid = current_tgid();
  struct kfd_process new = {
    .start_ns = process_start_ns(bpf_get_current_task_btf()),
    .cgroup_id = bpf_get_current_cgroup_id(),
  };

  struct kfd_process *process = bpf_map_lookup_elem(&kfd_processes, &tgid);
  if (process && process->start_ns == new.start_ns) {
    return;
  }

  if (bpf_map_update_elem(&kfd_processes, &tgid, &new, BPF_ANY)) {
    count(COUNTER_DROPPED);
  }
}

static __always_inline void remove_process(void) {
  __u32 tgid = current_tgid();

  bpf_map_delete_elem(&kfd_processes, &tgid);
}

static __always_inline void count_unfinished(struct task_struct *task) {
  struct module_call *call = bpf_task_storage_get(&module_calls, task, NULL, 0);
  if (call && call->active) {
    count(COUNTER_MISSED);
  }
}

static __always_inline __u8 track_alloc(const struct module_call *call, long ret, __u64 *alloc_bytes) {
  __u32 size = (call->cmd >> 16) & 0x3FFF;
  struct kfd_alloc alloc = {};

  if (size > sizeof(alloc)) {
    size = sizeof(alloc);
  }

  if (bpf_probe_read_user(&alloc, size, (const void *)call->arg)) {
    count(COUNTER_UNREADABLE);
    return KindUnknown;
  }

  if (!(alloc.flags & KFD_IOC_ALLOC_MEM_FLAGS_VRAM)) {
    return KindUnknown;
  }

  if (!ret) {
    *alloc_bytes = alloc.flags & KFD_IOC_ALLOC_MEM_FLAGS_AQL_QUEUE_MEM ? alloc.size / 2 : alloc.size;
  }

  return KindAlloc;
}

static __always_inline void call_lost(const struct module_call *call, __u8 handler) {
}

static __always_inline __u8 call_finished(const struct module_call *call, __u8 handler, long ret, __u64 *alloc_bytes) {
  if (ret == -EBADF) {
    remove_process();
  }

  switch (call->cmd & 0xFF) {
  case KFD_IOC_WAIT_EVENTS:
    return KindWait;
  case KFD_IOC_ALLOC_MEMORY_OF_GPU:
    return track_alloc(call, ret, alloc_bytes);
  }

  return KindUnknown;
}

SEC("fentry/kfd_ioctl")
int BPF_PROG(kubenpu_kfd_fentry, struct file *file, unsigned int cmd, unsigned long arg) {
  add_process();
  return enter(file, cmd, arg, HOOK_FENTRY, HANDLER_KFD);
}

SEC("fexit/kfd_ioctl")
int BPF_PROG(kubenpu_kfd_fexit, struct file *file, unsigned int cmd, unsigned long arg, long ret) {
  return leave(ret, HOOK_FENTRY, HANDLER_KFD);
}

SEC("kprobe")
int BPF_KPROBE(kubenpu_kfd_kprobe, struct file *file, unsigned int cmd, unsigned long arg) {
  add_process();
  return enter(file, cmd, arg, HOOK_KPROBE, HANDLER_KFD);
}

SEC("kretprobe")
int BPF_KRETPROBE(kubenpu_kfd_kretprobe, long ret) {
  return leave(ret, HOOK_KPROBE, HANDLER_KFD);
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(kubenpu_kfd_process_exit, struct task_struct *task) {
  count_unfinished(task);
  return process_exit(&kfd_processes, task);
}
