#include "vmlinux.h"
#include "common.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES_NVIDIA_EVENTS	(512 * 1024)
#define MAX_ENTRIES_NVIDIA_FILES	4096
#define MAX_ENTRIES_NVIDIA_PROCESSES	4096
#define MAX_ENTRIES_NVIDIA_CLIENTS	4096
#define MAX_ENTRIES_NVIDIA_OBJECTS	65536

#define HOOK_FENTRY	1
#define HOOK_KPROBE	2

#define HANDLER_RM	0
#define HANDLER_UVM	1
#define MAX_HANDLERS	2

#define MAX_HANDOVER_NS	1000000000ULL

#define COUNTER_DROPPED	0
#define COUNTER_UNREADABLE	1
#define COUNTER_MISSED	2
#define MAX_COUNTERS	3

#define UNKNOWN_STARTED_BEFORE	1
#define UNKNOWN_CLIENT	2
#define UNKNOWN_CALL_LOST	3

#define NV_ESC_RM_ALLOC_OBJECT	0x28
#define NV_ESC_RM_FREE	0x29
#define NV_ESC_RM_ALLOC	0x2B
#define NV_ESC_RM_DUP_OBJECT	0x34
#define NV_ESC_RM_VID_HEAP_CONTROL	0x4A
#define NV_ESC_IOCTL_XFER_CMD	211

#define NV01_ROOT	0x0
#define NV01_ROOT_NON_PRIV	0x1
#define NV01_MEMORY_LOCAL_USER	0x40
#define NV01_ROOT_CLIENT	0x41
#define NV01_DEVICE_0	0x80
#define NV20_SUBDEVICE_0	0x2080

#define NVOS05_SIZE	20
#define NVOS21_SIZE	32
#define NVOS32_SIZE	184
#define NVOS64_SIZE	48
#define NVOS64_FLAGS_FINN_SERIALIZED	(1 << 0)
#define NV_MEMORY_ALLOCATION_SIZE_OFFSET	64

#define NVOS32_FUNCTION_ALLOC_SIZE	2
#define NVOS32_FUNCTION_FREE	3
#define NVOS32_FUNCTION_ALLOC_TILED_PITCH_HEIGHT	6
#define NVOS32_FUNCTION_ALLOC_SIZE_RANGE	14
#define NVOS32_ALLOC_FLAGS_VIRTUAL	(1 << 19)
#define NVOS32_ATTR_LOCATION_MASK	(3 << 25)

char LICENSE[] SEC("license") = "GPL";

const struct event *unused_event __attribute__((unused));

struct nvidia_settings {
  __u64  known_since_ns;
  __u32  hooks[MAX_HANDLERS];
};

struct nvidia_file {
  __u64  created_ns;
  __u64  cgroup_id;
  __u32  tgid;
  __u32  old;
};

struct nvidia_process {
  __u64  start_ns;
  __u64  cgroup_id;
  __u32  unknown;
  __u32  _pad;
};

struct nvidia_client {
  __u64  created_ns;
  __u64  file;
  __u64  file_created_ns;
  __u64  process_start_ns;
  __u64  cgroup_id;
  __u32  tgid;
  __u32  _pad;
};

struct nvidia_object_key {
  __u64  client_created_ns;
  __u32  client;
  __u32  object;
};

struct nvidia_object {
  __u64  created_ns;
  __u64  parent_created_ns;
  __u64  size;
  __u64  memory_created_ns;
  __u32  memory_client;
  __u32  memory_object;
  __u32  parent;
  __u32  _pad;
};

struct nvidia_call {
  __u64  timestamp;
  __u64  start_ns;
  __u64  cgroup_id;
  __u64  file;
  __u64  arg;
  __u32  cmd;
  __u32  minor;
  __u16  major;
  __u8   hook;
  __u8   handler;
  __u8   active;
  __u8   _pad[3];
};

struct nvidia_request {
  __u32  nr;
  __u32  size;
  __u64  arg;
};

struct nvidia_alloc {
  __u32  client;
  __u32  parent;
  __u32  object;
  __u32  class;
  __u32  params[2];
  __u32  tail[6];
};

struct nvidia_free {
  __u32  client;
  __u32  parent;
  __u32  object;
  __u32  status;
};

struct nvidia_dup {
  __u32  client;
  __u32  parent;
  __u32  object;
  __u32  source_client;
  __u32  source_object;
  __u32  flags;
  __u32  status;
};

struct nvidia_heap {
  __u32  client;
  __u32  parent;
  __u32  function;
  __u32  head[2];
  __u32  status;
  __u32  middle[5];
  __u32  object;
  __u32  tail[12];
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct nvidia_settings);
} nvidia_config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_NVIDIA_FILES);
  __type(key, __u64);
  __type(value, struct nvidia_file);
} nvidia_files SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_NVIDIA_PROCESSES);
  __type(key, __u32);
  __type(value, struct nvidia_process);
} nvidia_processes SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_NVIDIA_CLIENTS);
  __type(key, __u32);
  __type(value, struct nvidia_client);
} nvidia_clients SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_NVIDIA_OBJECTS);
  __type(key, struct nvidia_object_key);
  __type(value, struct nvidia_object);
} nvidia_objects SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct nvidia_call);
} nvidia_calls SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, MAX_ENTRIES_NVIDIA_EVENTS);
} nvidia_events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, MAX_COUNTERS);
  __type(key, __u32);
  __type(value, __u64);
} nvidia_counters SEC(".maps");

static __always_inline void count(__u32 counter) {
  __u64 *value = bpf_map_lookup_elem(&nvidia_counters, &counter);
  if (value) {
    *value += 1;
  }
}

static __always_inline __u32 current_tgid(void) {
  return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline __u64 container_start_ns(struct task_struct *task) {
  struct pid_namespace *pid_ns = NULL;
  struct task_struct *reaper = NULL;
  struct nsproxy *nsproxy = NULL;
  __u64 start_ns = 0;

  bpf_probe_read_kernel(&nsproxy, sizeof(nsproxy), &task->nsproxy);
  bpf_probe_read_kernel(&pid_ns, sizeof(pid_ns), &nsproxy->pid_ns_for_children);
  bpf_probe_read_kernel(&reaper, sizeof(reaper), &pid_ns->child_reaper);
  bpf_probe_read_kernel(&start_ns, sizeof(start_ns), &reaper->start_boottime);
  return start_ns;
}

static __noinline struct nvidia_process *get_process(void) {
  struct task_struct *task = bpf_get_current_task_btf();
  struct task_struct *leader = NULL;
  __u32 tgid = current_tgid();
  __u64 start_ns = 0;
  __u32 zero = 0;

  bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
  bpf_probe_read_kernel(&start_ns, sizeof(start_ns), &leader->start_boottime);

  struct nvidia_process *process = bpf_map_lookup_elem(&nvidia_processes, &tgid);
  if (process && process->start_ns == start_ns) {
    return process;
  }

  struct nvidia_process new = {.start_ns = start_ns, .cgroup_id = bpf_get_current_cgroup_id()};
  struct nvidia_settings *settings = bpf_map_lookup_elem(&nvidia_config, &zero);
  if (!settings || (settings->known_since_ns && container_start_ns(task) < settings->known_since_ns)) {
    new.unknown = UNKNOWN_STARTED_BEFORE;
  }

  if (bpf_map_update_elem(&nvidia_processes, &tgid, &new, BPF_ANY)) {
    count(COUNTER_DROPPED);
    return NULL;
  }

  return bpf_map_lookup_elem(&nvidia_processes, &tgid);
}

static __always_inline void set_unknown(__u32 reason) {
  struct nvidia_process *process = get_process();
  if (process && !process->unknown) {
    process->unknown = reason;
  }
}

static __always_inline void set_owner_unknown(const struct nvidia_client *client) {
  __u32 tgid = client->tgid;

  struct nvidia_process *process = bpf_map_lookup_elem(&nvidia_processes, &tgid);
  if (process && !process->unknown) {
    process->unknown = UNKNOWN_CALL_LOST;
  }
}

static __always_inline void count_unreadable(long ret) {
  count(COUNTER_UNREADABLE);
  if (!ret) {
    set_unknown(UNKNOWN_CALL_LOST);
  }
}

static __always_inline bool read_argument(void *argument, __u32 read_size, __u32 size,
                                          const struct nvidia_request *request, long ret) {
  if (ret && request->size != size) {
    return false;
  }

  if (request->size != size || bpf_probe_read_user(argument, read_size, (const void *)request->arg)) {
    count_unreadable(ret);
    return false;
  }

  return true;
}

static __noinline int add_client(const struct nvidia_call *call, __u32 handle) {
  if (!call) {
    return 0;
  }

  struct nvidia_process *process = get_process();
  if (!process) {
    return 0;
  }

  __u64 key = call->file;
  struct nvidia_file *file = bpf_map_lookup_elem(&nvidia_files, &key);
  if (!file) {
    struct nvidia_file new = {
      .created_ns = call->start_ns,
      .cgroup_id = call->cgroup_id,
      .tgid = current_tgid(),
    };

    bpf_map_update_elem(&nvidia_files, &key, &new, BPF_NOEXIST);
    file = bpf_map_lookup_elem(&nvidia_files, &key);
  }
  if (!file) {
    count(COUNTER_DROPPED);
    process->unknown = UNKNOWN_CALL_LOST;
    return 0;
  }

  struct nvidia_client client = {};
  client.created_ns = call->start_ns;
  client.file = key;
  client.file_created_ns = file->created_ns;
  client.process_start_ns = process->start_ns;
  client.cgroup_id = call->cgroup_id;
  client.tgid = current_tgid();

  if (bpf_map_update_elem(&nvidia_clients, &handle, &client, BPF_ANY)) {
    count(COUNTER_DROPPED);
    process->unknown = UNKNOWN_CALL_LOST;
  }

  return 0;
}

static __noinline int add_old_file(const struct nvidia_call *call) {
  if (!call) {
    return 0;
  }

  __u64 key = call->file;
  struct nvidia_file new = {
    .created_ns = call->start_ns,
    .cgroup_id = call->cgroup_id,
    .tgid = current_tgid(),
    .old = 1,
  };

  bpf_map_update_elem(&nvidia_files, &key, &new, BPF_NOEXIST);
  struct nvidia_file *file = bpf_map_lookup_elem(&nvidia_files, &key);
  if (!file) {
    count(COUNTER_DROPPED);
  }
  if (!file || !file->old || file->cgroup_id != call->cgroup_id) {
    set_unknown(UNKNOWN_CLIENT);
  }

  return 0;
}

static __always_inline struct nvidia_client *find_client(const struct nvidia_call *call, __u32 handle) {
  struct nvidia_client *client = bpf_map_lookup_elem(&nvidia_clients, &handle);
  if (client && (client->tgid == current_tgid() || client->cgroup_id == call->cgroup_id)) {
    return client;
  }

  return NULL;
}

static __noinline int add_object(struct nvidia_object_key *key, struct nvidia_object *object) {
  if (!key || !object) {
    return 0;
  }

  __u32 handle = key->client;
  struct nvidia_client *client = bpf_map_lookup_elem(&nvidia_clients, &handle);
  if (!client) {
    return 0;
  }

  key->client_created_ns = client->created_ns;
  object->parent_created_ns = client->created_ns;
  if (object->parent == key->client) {
    object->parent = 0;
  }

  if (object->parent) {
    struct nvidia_object_key parent_key = *key;
    parent_key.object = object->parent;

    struct nvidia_object *parent = bpf_map_lookup_elem(&nvidia_objects, &parent_key);
    if (!parent) {
      set_owner_unknown(client);
      return 0;
    }
    object->parent_created_ns = parent->created_ns;
  }

  if (bpf_map_update_elem(&nvidia_objects, key, object, BPF_ANY)) {
    count(COUNTER_DROPPED);
    set_owner_unknown(client);
  }

  return 0;
}

static __always_inline void add_memory(const struct nvidia_call *call, __u32 client, __u32 parent, __u32 handle,
                                       __u64 size) {
  struct nvidia_object_key key = {.client = client, .object = handle};
  struct nvidia_object object = {
    .created_ns = call->start_ns,
    .size = size,
    .memory_created_ns = call->start_ns,
    .memory_client = client,
    .memory_object = handle,
    .parent = parent,
  };

  add_object(&key, &object);
}

static __always_inline void remove_object(const struct nvidia_call *call, __u32 client_handle, __u32 handle) {
  struct nvidia_client *client = find_client(call, client_handle);
  if (!client) {
    return;
  }

  if (handle == client_handle) {
    if (client->created_ns < call->start_ns) {
      bpf_map_delete_elem(&nvidia_clients, &client_handle);
    }
    return;
  }

  struct nvidia_object_key key = {
    .client_created_ns = client->created_ns,
    .client = client_handle,
    .object = handle,
  };

  struct nvidia_object *object = bpf_map_lookup_elem(&nvidia_objects, &key);
  if (object && object->created_ns < call->start_ns) {
    bpf_map_delete_elem(&nvidia_objects, &key);
  }
}

static __always_inline bool read_alloc(struct nvidia_alloc *alloc, const struct nvidia_request *request, long ret,
                                       __u32 *status, __u32 *flags) {
  if (request->nr == NV_ESC_RM_ALLOC_OBJECT) {
    if (!read_argument(alloc, NVOS05_SIZE, NVOS05_SIZE, request, ret)) {
      return false;
    }
    *status = alloc->params[0];
    return true;
  }

  if (request->size == NVOS64_SIZE) {
    if (!read_argument(alloc, NVOS64_SIZE, NVOS64_SIZE, request, ret)) {
      return false;
    }
    *flags = alloc->tail[3];
    *status = alloc->tail[4];
    return true;
  }

  if (!read_argument(alloc, NVOS21_SIZE, NVOS21_SIZE, request, ret)) {
    return false;
  }
  *status = alloc->tail[1];
  return true;
}

static __noinline int track_alloc(const struct nvidia_call *call, const struct nvidia_request *request, long ret,
                                  __u64 *alloc_bytes) {
  struct nvidia_alloc alloc = {};
  __u32 status = 0;
  __u32 flags = 0;
  __u64 size = 0;

  if (!call || !request || !alloc_bytes) {
    return KindUnknown;
  }

  if (!read_alloc(&alloc, request, ret, &status, &flags)) {
    return KindUnknown;
  }

  int kind = alloc.class == NV01_MEMORY_LOCAL_USER ? KindAlloc : KindUnknown;
  if (ret || status) {
    return kind;
  }

  if (alloc.class == NV01_ROOT || alloc.class == NV01_ROOT_NON_PRIV || alloc.class == NV01_ROOT_CLIENT) {
    add_client(call, alloc.object);
    return kind;
  }

  if (kind == KindAlloc) {
    __u64 params = ((__u64)alloc.params[1] << 32) | alloc.params[0];

    if (flags & NVOS64_FLAGS_FINN_SERIALIZED ||
        bpf_probe_read_user(&size, sizeof(size), (const void *)(params + NV_MEMORY_ALLOCATION_SIZE_OFFSET))) {
      count_unreadable(ret);
      return kind;
    }
    *alloc_bytes = size;
  }

  if (!find_client(call, alloc.client)) {
    add_old_file(call);
    return kind;
  }

  if (kind == KindAlloc) {
    add_memory(call, alloc.client, alloc.parent, alloc.object, size);
  } else if (alloc.class == NV01_DEVICE_0 || alloc.class == NV20_SUBDEVICE_0) {
    struct nvidia_object_key key = {.client = alloc.client, .object = alloc.object};
    struct nvidia_object object = {.created_ns = call->start_ns, .parent = alloc.parent};

    add_object(&key, &object);
  }

  return kind;
}

static __noinline int track_heap(const struct nvidia_call *call, const struct nvidia_request *request, long ret,
                                 __u64 *alloc_bytes) {
  struct nvidia_heap heap = {};

  if (!call || !request || !alloc_bytes) {
    return KindUnknown;
  }

  if (!read_argument(&heap, sizeof(heap), NVOS32_SIZE, request, ret)) {
    return KindUnknown;
  }

  if (heap.function == NVOS32_FUNCTION_FREE) {
    if (!ret && !heap.status) {
      remove_object(call, heap.client, heap.object);
    }
    return KindUnknown;
  }

  __u32 attr = heap.tail[2];
  __u32 size_low = heap.tail[10];
  __u32 size_high = heap.tail[11];

  if (heap.function == NVOS32_FUNCTION_ALLOC_TILED_PITCH_HEIGHT) {
    attr = heap.tail[4];
  } else if (heap.function == NVOS32_FUNCTION_ALLOC_SIZE_RANGE) {
    size_low = heap.tail[8];
    size_high = heap.tail[9];
  } else if (heap.function != NVOS32_FUNCTION_ALLOC_SIZE) {
    return KindUnknown;
  }

  if (heap.tail[1] & NVOS32_ALLOC_FLAGS_VIRTUAL || attr & NVOS32_ATTR_LOCATION_MASK) {
    return KindUnknown;
  }

  if (ret || heap.status) {
    return KindAlloc;
  }

  *alloc_bytes = ((__u64)size_high << 32) | size_low;
  if (find_client(call, heap.client)) {
    add_memory(call, heap.client, heap.parent, heap.object, *alloc_bytes);
  } else {
    add_old_file(call);
  }

  return KindAlloc;
}

static __noinline int track_free(const struct nvidia_call *call, const struct nvidia_request *request, long ret) {
  struct nvidia_free free = {};

  if (!call || !request) {
    return 0;
  }

  if (!read_argument(&free, sizeof(free), sizeof(free), request, ret)) {
    return 0;
  }

  if (!ret && !free.status) {
    remove_object(call, free.client, free.object);
  }

  return 0;
}

static __noinline int track_dup(const struct nvidia_call *call, const struct nvidia_request *request, long ret) {
  struct nvidia_dup dup = {};

  if (!call || !request) {
    return 0;
  }

  if (!read_argument(&dup, sizeof(dup), sizeof(dup), request, ret)) {
    return 0;
  }

  if (ret || dup.status) {
    return 0;
  }

  __u32 source_handle = dup.source_client;
  struct nvidia_client *source = bpf_map_lookup_elem(&nvidia_clients, &source_handle);
  if (!source || !find_client(call, dup.client)) {
    add_old_file(call);
    return 0;
  }

  struct nvidia_object_key key = {
    .client_created_ns = source->created_ns,
    .client = dup.source_client,
    .object = dup.source_object,
  };
  struct nvidia_object *original = bpf_map_lookup_elem(&nvidia_objects, &key);
  if (!original) {
    return 0;
  }

  struct nvidia_object object = *original;
  object.created_ns = call->start_ns;
  object.parent = dup.parent;
  key.client = dup.client;
  key.object = dup.object;

  add_object(&key, &object);
  return 0;
}

static __noinline int track_memory(const struct nvidia_call *call, long ret, __u64 *alloc_bytes) {
  if (!call || !alloc_bytes) {
    return KindUnknown;
  }

  struct nvidia_request request = {
    .nr = call->cmd & 0xFF,
    .size = (call->cmd >> 16) & 0x3FFF,
    .arg = call->arg,
  };

  if (request.nr == NV_ESC_IOCTL_XFER_CMD &&
      bpf_probe_read_user(&request, sizeof(request), (const void *)call->arg)) {
    count_unreadable(ret);
    return KindUnknown;
  }

  switch (request.nr) {
  case NV_ESC_RM_ALLOC:
  case NV_ESC_RM_ALLOC_OBJECT:
    return track_alloc(call, &request, ret, alloc_bytes);
  case NV_ESC_RM_VID_HEAP_CONTROL:
    return track_heap(call, &request, ret, alloc_bytes);
  case NV_ESC_RM_FREE:
    track_free(call, &request, ret);
    break;
  case NV_ESC_RM_DUP_OBJECT:
    track_dup(call, &request, ret);
    break;
  }

  return KindUnknown;
}

static __always_inline bool changes_memory(__u8 handler, __u32 cmd) {
  if (handler != HANDLER_RM) {
    return false;
  }

  switch (cmd & 0xFF) {
  case NV_ESC_RM_ALLOC:
  case NV_ESC_RM_ALLOC_OBJECT:
  case NV_ESC_RM_VID_HEAP_CONTROL:
  case NV_ESC_RM_FREE:
  case NV_ESC_RM_DUP_OBJECT:
  case NV_ESC_IOCTL_XFER_CMD:
    return true;
  }

  return false;
}

static __always_inline bool kprobe_active(__u8 handler) {
  __u32 zero = 0;

  struct nvidia_settings *settings = bpf_map_lookup_elem(&nvidia_config, &zero);
  return settings && settings->hooks[handler] == HOOK_KPROBE;
}

static __always_inline void set_device(struct nvidia_call *call, struct file *file) {
  struct inode *inode = NULL;
  dev_t rdev = 0;

  bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
  bpf_probe_read_kernel(&rdev, sizeof(rdev), &inode->i_rdev);
  call->major = rdev >> 20;
  call->minor = rdev & 0xFFFFF;
}

static __always_inline int enter(struct file *file, __u32 cmd, __u64 arg, __u8 hook, __u8 handler) {
  if (hook == HOOK_KPROBE && !kprobe_active(handler)) {
    return 0;
  }

  struct nvidia_call *call = bpf_task_storage_get(&nvidia_calls, bpf_get_current_task_btf(), NULL,
                                                  BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!call) {
    return 0;
  }

  __u64 start_ns = bpf_ktime_get_ns();
  if (call->active) {
    if (call->hook != hook && call->file == (__u64)file && call->cmd == cmd && call->arg == arg &&
        start_ns - call->start_ns < MAX_HANDOVER_NS) {
      return 0;
    }

    count(COUNTER_MISSED);
    if (changes_memory(call->handler, call->cmd)) {
      set_unknown(UNKNOWN_CALL_LOST);
    }
  }

  set_device(call, file);
  call->timestamp = bpf_ktime_get_tai_ns();
  call->start_ns = start_ns;
  call->cgroup_id = bpf_get_current_cgroup_id();
  call->file = (__u64)file;
  call->arg = arg;
  call->cmd = cmd;
  call->hook = hook;
  call->handler = handler;
  call->active = 1;
  return 0;
}

static __always_inline int leave(long ret, __u8 hook, __u8 handler) {
  __u64 now = bpf_ktime_get_ns();

  struct nvidia_call *call = bpf_task_storage_get(&nvidia_calls, bpf_get_current_task_btf(), NULL, 0);
  if (call && call->hook != hook) {
    return 0;
  }

  if (!call || !call->active) {
    count(COUNTER_MISSED);
    if (handler == HANDLER_RM) {
      set_unknown(UNKNOWN_CALL_LOST);
    }
    return 0;
  }
  call->active = 0;

  struct nvidia_call copy = *call;
  __u64 alloc_bytes = 0;
  __u8 kind = handler == HANDLER_RM ? track_memory(&copy, ret, &alloc_bytes) : KindUnknown;

  struct event *event = bpf_ringbuf_reserve(&nvidia_events, sizeof(struct event), 0);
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
  __builtin_memset(event->_pad, 0, sizeof(event->_pad));
  bpf_ringbuf_submit(event, 0);
  return 0;
}

static __always_inline int close_file(struct file *file) {
  __u64 key = (__u64)file;

  bpf_map_delete_elem(&nvidia_files, &key);
  return 0;
}

SEC("fentry/nvidia_unlocked_ioctl")
int BPF_PROG(kubenpu_nvidia_rm_fentry, struct file *file, unsigned int cmd, unsigned long arg) {
  return enter(file, cmd, arg, HOOK_FENTRY, HANDLER_RM);
}

SEC("fexit/nvidia_unlocked_ioctl")
int BPF_PROG(kubenpu_nvidia_rm_fexit, struct file *file, unsigned int cmd, unsigned long arg, long ret) {
  return leave(ret, HOOK_FENTRY, HANDLER_RM);
}

SEC("kprobe")
int BPF_KPROBE(kubenpu_nvidia_rm_kprobe, struct file *file, unsigned int cmd, unsigned long arg) {
  return enter(file, cmd, arg, HOOK_KPROBE, HANDLER_RM);
}

SEC("kretprobe")
int BPF_KRETPROBE(kubenpu_nvidia_rm_kretprobe, long ret) {
  return leave(ret, HOOK_KPROBE, HANDLER_RM);
}

SEC("fentry/uvm_unlocked_ioctl_entry")
int BPF_PROG(kubenpu_nvidia_uvm_fentry, struct file *file, unsigned int cmd, unsigned long arg) {
  return enter(file, cmd, arg, HOOK_FENTRY, HANDLER_UVM);
}

SEC("fexit/uvm_unlocked_ioctl_entry")
int BPF_PROG(kubenpu_nvidia_uvm_fexit, struct file *file, unsigned int cmd, unsigned long arg, long ret) {
  return leave(ret, HOOK_FENTRY, HANDLER_UVM);
}

SEC("kprobe")
int BPF_KPROBE(kubenpu_nvidia_uvm_kprobe, struct file *file, unsigned int cmd, unsigned long arg) {
  return enter(file, cmd, arg, HOOK_KPROBE, HANDLER_UVM);
}

SEC("kretprobe")
int BPF_KRETPROBE(kubenpu_nvidia_uvm_kretprobe, long ret) {
  return leave(ret, HOOK_KPROBE, HANDLER_UVM);
}

SEC("fentry/nvidia_close")
int BPF_PROG(kubenpu_nvidia_close_fentry, struct inode *inode, struct file *file) {
  return close_file(file);
}

SEC("kprobe")
int BPF_KPROBE(kubenpu_nvidia_close_kprobe, struct inode *inode, struct file *file) {
  return close_file(file);
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(kubenpu_nvidia_process_exit, struct task_struct *task) {
  __u32 tgid = task->tgid;

  if (task->signal->live.counter == 0) {
    bpf_map_delete_elem(&nvidia_processes, &tgid);
  }

  return 0;
}
