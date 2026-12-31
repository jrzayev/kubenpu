# sched_ext placement hints

Optional and off by default. On a machine with more than one NUMA node the agent can
load a `sched_ext` scheduler. It runs each process on CPUs that are close to the
device that the process uses. The application is not changed.

```
ffmpeg: submit, alloc or wait on 226:128
  └─ second fentry program on drm_ioctl
       └─ hints[tgid] ← {numa_node of 226:128, now}
            └─ sched_ext, every wakeup of any ffmpeg thread
                 ├─ hint younger than KUBENPU_SCHED_HINT_TTL → idle CPU on that node,
                 │                                             else any idle CPU,
                 │                                             else queue on that node
                 └─ no hint                                   → kernel default idle CPU,
                                                                else queue on the current node
```

It works for devices that go through `drm_ioctl`, not for NVIDIA, ROCm and VFIO.

It was tested only in a VM. There is no number yet for how much faster a real
workload gets.

## How it decides

Each NUMA node has one queue for all tasks, sorted by virtual time, so tasks with and
without a hint get a fair share. A hint does not hold a task back while a CPU is idle:

- If the node of the device is busy, the task runs on another node and counts as
  `hint_spill`.
- A CPU that has no work takes tasks from the queues of other nodes.
- A task with a hint that runs on another node without sleeping moves to an idle CPU
  on the node of the device when its time slice ends (`hint_migrate`).

## Turn it on

| | |
|---|---|
| Helm | `config.schedExt=1` |
| Kustomize | component `sched-ext` |
| variable | `KUBENPU_SCHED_EXT=1` |

It needs Linux 6.15 or newer with `CONFIG_SCHED_CLASS_EXT=y`.

The agent does not load the scheduler when

- fewer than two NUMA nodes have CPUs,
- no supported device reports a NUMA node with CPUs,
- another `sched_ext` scheduler is active.

It logs the reason and exports metrics as usual. If the kernel stops the scheduler,
for example after CPU hotplug or when a task had to wait too long, the default
scheduler takes over and the agent logs the reason.

## What it changes for other tasks

While it is loaded, every `SCHED_NORMAL` task of the machine runs under it, and
`cpu.max` and `cpu.weight` of cgroups are not enforced. So CPU limits and requests of
pods have no effect on CPU time.

## Metrics

`kubenpu_sched_ext_enabled` is 1 while the scheduler is attached.
`kubenpu_sched_ext_events_total` counts its decisions in the label `event`:

| event | meaning |
|-------|---------|
| `hint_idle` | with a hint, idle CPU on the node of the device |
| `hint_spill` | with a hint, idle CPU on another node |
| `hint_queued` | with a hint, waits in the queue of the node of the device |
| `hint_migrate` | with a hint, moved to the node of the device at the end of a slice |
| `direct` | without a hint, idle CPU |
| `queued` | without a hint, waits in a queue |
| `steal` | a CPU took a task from the queue of another node |
