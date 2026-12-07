#include "vmlinux.h"
#include "common.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_NODES			64
#define MAX_ENTRIES_SCHED_DEVICES	32
#define MAX_ENTRIES_SCHED_IOCTLS	640
#define MAX_ENTRIES_HINTS		4096
#define SLICE_NS			SCX_SLICE_DFL
#define PF_KTHREAD			0x00200000
#define ERR_NOENT			2
#define ERR_NOMEM			12

#define BPF_STRUCT_OPS(name, args...) \
  SEC("struct_ops/" #name) BPF_PROG(name, ##args)

#define BPF_STRUCT_OPS_SLEEPABLE(name, args...) \
  SEC("struct_ops.s/" #name) BPF_PROG(name, ##args)

char LICENSE[] SEC("license") = "GPL";

struct sched_device {
  __u32  vendor_id;
  __s32  node;
};

struct task_hint {
  __s32  node;
  __u32  _pad;
  __u64  last_seen;
};

struct sched_exit_info {
  __s32  kind;
  __u32  _pad;
  __s64  exit_code;
  __u8   reason[128];
  __u8   msg[1024];
};

enum sched_stat {
  SCHED_STAT_HINT_IDLE,
  SCHED_STAT_HINT_SPILL,
  SCHED_STAT_HINT_QUEUED,
  SCHED_STAT_DIRECT,
  SCHED_STAT_QUEUED,
  SCHED_STAT_STEAL,
  SCHED_STAT_HINT_MIGRATE,
  SCHED_STAT_MAX,
};

struct node_ctx {
  struct bpf_cpumask __kptr *cpumask;
};

const volatile __s64 hint_ttl_ns = 30LL * 1000 * 1000 * 1000;

__u32 nr_nodes = 1;
__u32 nr_cpus = 1;
__u64 vtime_now;
struct sched_exit_info uei;

const enum sched_stat *unused_sched_stat __attribute__((unused));

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_SCHED_DEVICES);
  __type(key, struct device_key);
  __type(value, struct sched_device);
} sched_devices SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_SCHED_IOCTLS);
  __type(key, struct ioctl_key);
  __type(value, __u8);
} sched_ioctls SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES_HINTS);
  __type(key, __u32);
  __type(value, struct task_hint);
} hints SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, MAX_NODES);
  __type(key, __u32);
  __type(value, struct node_ctx);
} node_ctxs SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, SCHED_STAT_MAX);
  __type(key, __u32);
  __type(value, __u64);
} sched_stats SEC(".maps");

static __always_inline void stat_inc(enum sched_stat idx) {
  __u32 key = idx;
  __u64 *cnt = bpf_map_lookup_elem(&sched_stats, &key);
  if (cnt) {
    (*cnt)++;
  }
}

static __always_inline bool vtime_before(__u64 a, __u64 b) {
  return (__s64)(a - b) < 0;
}

static __always_inline const struct cpumask *cast_mask(struct bpf_cpumask *mask) {
  return (const struct cpumask *)mask;
}

static __always_inline struct bpf_cpumask *node_mask(__s32 node) {
  __u32 key = node;
  struct node_ctx *ctx = bpf_map_lookup_elem(&node_ctxs, &key);
  if (!ctx) {
    return NULL;
  }
  return ctx->cpumask;
}

static __always_inline __s32 cpu_node(__s32 cpu) {
  __s32 node;

  if (cpu < 0 || (__u32)cpu >= nr_cpus) {
    return 0;
  }

  node = scx_bpf_cpu_node(cpu);
  if (node < 0 || (__u32)node >= nr_nodes) {
    return 0;
  }
  return node;
}

static __always_inline bool node_allowed(struct task_struct *p, __s32 node) {
  struct bpf_cpumask *mask = node_mask(node);
  if (!mask) {
    return false;
  }
  return bpf_cpumask_intersects(cast_mask(mask), p->cpus_ptr);
}

static __always_inline __s32 task_hint_node(struct task_struct *p) {
  __u32 tgid = p->tgid;
  struct task_hint *hint;
  __s32 node;

  hint = bpf_map_lookup_elem(&hints, &tgid);
  if (!hint) {
    return -1;
  }

  if ((__s64)(bpf_ktime_get_ns() - hint->last_seen) > hint_ttl_ns) {
    return -1;
  }

  node = hint->node;
  if (node < 0 || (__u32)node >= nr_nodes) {
    return -1;
  }

  if (!node_allowed(p, node)) {
    return -1;
  }
  return node;
}

static __always_inline __s32 task_queue_node(struct task_struct *p) {
  __s32 node = cpu_node(scx_bpf_task_cpu(p));
  __u32 cpu;

  if (node_allowed(p, node)) {
    return node;
  }

  cpu = bpf_cpumask_first(p->cpus_ptr);
  if (cpu >= nr_cpus) {
    return node;
  }
  return cpu_node(cpu);
}

static __always_inline __s32 pick_hint_cpu(struct task_struct *p, __s32 prev_cpu, __s32 node) {
  __s32 cpu;

  if (cpu_node(prev_cpu) == node && bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr) &&
      scx_bpf_test_and_clear_cpu_idle(prev_cpu)) {
    return prev_cpu;
  }

  cpu = scx_bpf_pick_idle_cpu_node(p->cpus_ptr, node, SCX_PICK_IDLE_CORE | SCX_PICK_IDLE_IN_NODE);
  if (cpu < 0) {
    cpu = scx_bpf_pick_idle_cpu_node(p->cpus_ptr, node, SCX_PICK_IDLE_IN_NODE);
  }
  return cpu;
}

SEC("fentry/drm_ioctl")
int BPF_PROG(kubenpu_hint, struct file *filp, unsigned int cmd, unsigned long arg) {
  __u64 rdev = filp->f_inode->i_rdev;
  struct device_key dkey = {.major = rdev >> 20, .minor = rdev & 0xFFFFF};

  struct sched_device *dev = bpf_map_lookup_elem(&sched_devices, &dkey);
  if (!dev) {
    return 0;
  }

  struct ioctl_key ikey = {.vendor_id = dev->vendor_id, .nr = cmd & 0xFF};
  if (!bpf_map_lookup_elem(&sched_ioctls, &ikey)) {
    return 0;
  }

  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  __u64 now = bpf_ktime_get_ns();

  struct task_hint *hint = bpf_map_lookup_elem(&hints, &tgid);
  if (hint) {
    hint->node = dev->node;
    hint->last_seen = now;
    return 0;
  }

  struct task_hint new_hint = {.node = dev->node, ._pad = 0, .last_seen = now};
  bpf_map_update_elem(&hints, &tgid, &new_hint, BPF_ANY);
  return 0;
}

s32 BPF_STRUCT_OPS(kubenpu_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags) {
  bool is_idle = false;
  __s32 node = task_hint_node(p);
  __s32 cpu;

  if (node >= 0) {
    cpu = pick_hint_cpu(p, prev_cpu, node);
    if (cpu >= 0) {
      stat_inc(SCHED_STAT_HINT_IDLE);
      scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SLICE_NS, 0);
      return cpu;
    }
  }

  cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
  if (is_idle) {
    stat_inc(node >= 0 ? SCHED_STAT_HINT_SPILL : SCHED_STAT_DIRECT);
    scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SLICE_NS, 0);
  }
  return cpu;
}

void BPF_STRUCT_OPS(kubenpu_enqueue, struct task_struct *p, u64 enq_flags) {
  __u64 vtime = p->scx.dsq_vtime;
  __s32 node, cpu;

  if ((p->flags & PF_KTHREAD) && p->nr_cpus_allowed == 1 && (enq_flags & SCX_ENQ_WAKEUP)) {
    scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SLICE_NS, enq_flags);
    return;
  }

  if (enq_flags & SCX_ENQ_LAST) {
    node = task_hint_node(p);
    cpu = scx_bpf_task_cpu(p);
    if (node >= 0 && cpu_node(cpu) != node) {
      cpu = pick_hint_cpu(p, cpu, node);
      if (cpu >= 0) {
        stat_inc(SCHED_STAT_HINT_MIGRATE);
        scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu, SLICE_NS, enq_flags);
        scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
        return;
      }
    }
    scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SLICE_NS, enq_flags);
    return;
  }

  node = task_hint_node(p);
  if (node >= 0) {
    stat_inc(SCHED_STAT_HINT_QUEUED);
  } else {
    node = task_queue_node(p);
    stat_inc(SCHED_STAT_QUEUED);
  }

  if (vtime_before(vtime, vtime_now - SLICE_NS)) {
    vtime = vtime_now - SLICE_NS;
  }

  scx_bpf_dsq_insert_vtime(p, node, SLICE_NS, vtime, enq_flags);

  cpu = scx_bpf_pick_idle_cpu_node(p->cpus_ptr, node, 0);
  if (cpu >= 0) {
    scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
  }
}

void BPF_STRUCT_OPS(kubenpu_dispatch, s32 cpu, struct task_struct *prev) {
  __s32 node = cpu_node(cpu);
  __s32 i;

  if (scx_bpf_dsq_move_to_local(node)) {
    return;
  }

  bpf_for(i, 1, nr_nodes) {
    if (scx_bpf_dsq_move_to_local((node + i) % nr_nodes)) {
      stat_inc(SCHED_STAT_STEAL);
      return;
    }
  }
}

void BPF_STRUCT_OPS(kubenpu_running, struct task_struct *p) {
  if (vtime_before(vtime_now, p->scx.dsq_vtime)) {
    vtime_now = p->scx.dsq_vtime;
  }
}

void BPF_STRUCT_OPS(kubenpu_stopping, struct task_struct *p, bool runnable) {
  __u64 used = 0;

  if (p->scx.slice < SLICE_NS) {
    used = SLICE_NS - p->scx.slice;
  }
  p->scx.dsq_vtime += used * 100 / p->scx.weight;
}

void BPF_STRUCT_OPS(kubenpu_enable, struct task_struct *p) {
  p->scx.dsq_vtime = vtime_now;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(kubenpu_init) {
  const struct cpumask *possible;
  struct bpf_cpumask *mask, *old;
  struct node_ctx *nctx;
  __u32 key;
  __s32 i, node, ret;

  nr_cpus = scx_bpf_nr_cpu_ids();
  nr_nodes = scx_bpf_nr_node_ids();
  if (nr_nodes == 0) {
    nr_nodes = 1;
  }
  if (nr_nodes > MAX_NODES) {
    nr_nodes = MAX_NODES;
  }

  bpf_for(i, 0, nr_nodes) {
    ret = scx_bpf_create_dsq(i, -1);
    if (ret) {
      return ret;
    }

    key = i;
    nctx = bpf_map_lookup_elem(&node_ctxs, &key);
    if (!nctx) {
      return -ERR_NOENT;
    }

    mask = bpf_cpumask_create();
    if (!mask) {
      return -ERR_NOMEM;
    }

    old = bpf_kptr_xchg(&nctx->cpumask, mask);
    if (old) {
      bpf_cpumask_release(old);
    }
  }

  possible = scx_bpf_get_possible_cpumask();
  bpf_rcu_read_lock();
  bpf_for(i, 0, nr_cpus) {
    if (!bpf_cpumask_test_cpu(i, possible)) {
      continue;
    }

    node = scx_bpf_cpu_node(i);
    if (node < 0 || (__u32)node >= nr_nodes) {
      continue;
    }

    mask = node_mask(node);
    if (mask) {
      bpf_cpumask_set_cpu(i, mask);
    }
  }
  bpf_rcu_read_unlock();
  scx_bpf_put_cpumask(possible);

  return 0;
}

void BPF_STRUCT_OPS(kubenpu_exit, struct scx_exit_info *ei) {
  bpf_probe_read_kernel_str(uei.reason, sizeof(uei.reason), ei->reason);
  bpf_probe_read_kernel_str(uei.msg, sizeof(uei.msg), ei->msg);
  uei.exit_code = ei->exit_code;
  uei.kind = ei->kind;
}

SEC(".struct_ops.link")
struct sched_ext_ops kubenpu_ops = {
  .select_cpu = (void *)kubenpu_select_cpu,
  .enqueue = (void *)kubenpu_enqueue,
  .dispatch = (void *)kubenpu_dispatch,
  .running = (void *)kubenpu_running,
  .stopping = (void *)kubenpu_stopping,
  .enable = (void *)kubenpu_enable,
  .init = (void *)kubenpu_init,
  .exit = (void *)kubenpu_exit,
  .flags = SCX_OPS_BUILTIN_IDLE_PER_NODE | SCX_OPS_ENQ_LAST,
  .timeout_ms = 10000,
  .name = "kubenpu",
};
