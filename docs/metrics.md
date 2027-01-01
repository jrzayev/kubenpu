# Metrics

The agent serves Prometheus metrics at `/metrics`, port 8080. It also serves the
standard `go_*` and `process_*` metrics of the Prometheus client library.

- [Labels](#labels)
- [Calls](#calls)
- [Jobs](#jobs)
- [GPU memory and compute units](#gpu-memory-and-compute-units)
- [VFIO devices](#vfio-devices)
- [Devices](#devices)
- [Access control](#access-control)
- [Agent](#agent)
- [Useful queries](#useful-queries)
- [Lost events](#lost-events)

## Labels

| label | meaning |
|-------|---------|
| `namespace`, `pod`, `container` | who made the call. Without Kubernetes see [host-mode.md](host-mode.md) |
| `device` | PCI address, for example `0000:03:00.0`. It stays the same after a reboot, `card1` may not. Device files that all GPUs share have a name: `nvidiactl`, `nvidia-uvm`, `kfd` |
| `vendor` | `i915`, `xe`, `ivpu`, `nvidia`, `amdgpu`, `tpu`, `vfio`, `qaic`, `habanalabs` or `amdxdna` |
| `kind` | `submit` starts work, `alloc` asks for memory, `wait` waits for the device. `unknown` is every other call, only for NVIDIA and `/dev/kfd` |
| `errno` | name of the error, for example `ENOMEM` |
| `node` | not from the agent: the ServiceMonitor adds it, see [installation.md](installation.md#prometheus) |

In the tables below, *pod labels* are `namespace`, `pod` and `container`.

The series of a container are removed about 5 minutes after the container runtime
stops listing it.

## Calls

| metric | type | labels | vendors |
|--------|------|--------|---------|
| `kubenpu_ioctl_total` | counter | pod labels, `device`, `vendor`, `kind` | all, not `tpu` and `vfio` |
| `kubenpu_ioctl_errors_total` | counter | the same and `errno` | all, not `tpu` and `vfio` |
| `kubenpu_ioctl_duration_seconds` | histogram | pod labels, `device`, `vendor`, `kind` | all, not `tpu` and `vfio` |
| `kubenpu_alloc_bytes_total` | counter | pod labels, `device`, `vendor` | all, not `habanalabs`, `tpu` and `vfio` |
| `kubenpu_last_submit_timestamp_seconds` | gauge | pod labels, `device`, `vendor` | drivers with `submit` calls: all, not `nvidia`, `/dev/kfd`, `tpu` and `vfio` |

- `kubenpu_ioctl_total` counts a call when it returns, failed calls too. It is a
  number of calls, not utilization: on an Intel UHD 620 a workload with 4 times
  more submits used 7 times less device time.
- `kubenpu_ioctl_errors_total`: a `wait` with `ETIME` or `ETIMEDOUT` can be normal
  polling.
- `kubenpu_ioctl_duration_seconds` is the time inside the call. For `wait` it is how
  long the program was blocked, not how long the device worked.
- `kubenpu_alloc_bytes_total` is the sum of all requested bytes. Freed memory is not
  subtracted, so it is not the memory in use.

## Jobs

| metric | type | labels | vendors |
|--------|------|--------|---------|
| `kubenpu_jobs_total` | counter | pod labels, `device`, `vendor` | `i915`, `ivpu` |
| `kubenpu_job_inflight_seconds_total` | counter | pod labels, `device`, `vendor` | `i915`, `ivpu` |

- `kubenpu_jobs_total` counts finished jobs. On `i915` a job is one GPU request,
  and one submit can create several.
- `kubenpu_job_inflight_seconds_total` is the time from submit to finish, summed
  over all finished jobs. Time in the queue is included, and jobs that overlap add
  up. Its rate is the average number of jobs in flight.

## GPU memory and compute units

| metric | type | labels | vendors |
|--------|------|--------|---------|
| `kubenpu_gpu_memory_allocated_bytes` | gauge | pod labels, `device`, `vendor` | `nvidia`, `amdgpu` with `/dev/kfd` |
| `kubenpu_gpu_compute_units_busy` | gauge | pod labels, `device`, `vendor` | `amdgpu` with `/dev/kfd` |
| `kubenpu_gpu_compute_units` | gauge | `device`, `vendor` | `amdgpu` with `/dev/kfd` |

- `kubenpu_gpu_memory_allocated_bytes` is the GPU memory that a container has now.
  For `nvidia` the label `device` is empty, because the driver call does not say
  which GPU it is. When the memory of a process is not known, there is no value
  and the log says why. It is never reported as 0.
- `kubenpu_gpu_compute_units_busy` is one reading every 5 seconds, not an average.

## VFIO devices

For Google TPUs (`tpu`) and other devices behind `vfio-pci` (`vfio`).

| metric | type | labels | meaning |
|--------|------|--------|---------|
| `kubenpu_device_open` | gauge | pod labels, `device`, `vendor` | processes that hold the device now |
| `kubenpu_dma_mapped_bytes` | gauge | pod labels, `vendor` | host memory that the device can read and write |
| `kubenpu_interrupts_total` | counter | pod labels, `device`, `vendor`, `vector` | interrupts of the device. `vector` is the channel, the number in `vfio-msix[N]` in `/proc/interrupts` |

## Devices

| metric | type | labels | vendors |
|--------|------|--------|---------|
| `kubenpu_device_info` | gauge, always 1 | `device`, `vendor`, `driver`, `pci_id`, `numa_node` | all |
| `kubenpu_device_busy_seconds_total` | counter | `device`, `vendor` | `ivpu`, Linux 6.11+ |
| `kubenpu_device_memory_used_bytes` | gauge | `device`, `vendor` | `ivpu`, Linux 6.15+, and `amdgpu` |
| `kubenpu_device_open_at_start` | gauge | pod labels, `device`, `vendor` | all |

- Busy time and used memory are numbers of the driver for the whole device, not for
  one pod.
- `kubenpu_device_open_at_start` is the number of processes that had the device open
  when the agent started. It does not change later. It shows for which pods some
  calls are missing. In Kubernetes it needs `hostPID=true`, without it the metric is
  absent.

## Access control

Only with [`config.lsm`](access-control.md).

| metric | type | labels | meaning |
|--------|------|--------|---------|
| `kubenpu_access_denied_total` | counter | pod labels, `device`, `vendor`, `mode` | opens that the policy forbids. In mode `audit` they are counted but not blocked |
| `kubenpu_access_policy_info` | gauge, always 1 | `mode` | active mode |

## Agent

| metric | type | labels | meaning |
|--------|------|--------|---------|
| `kubenpu_events_dropped_total` | counter | `reason` | calls, jobs and interrupts that are missing in the other metrics, see [Lost events](#lost-events) |
| `kubenpu_cgroup_index_rebuilds_total` | counter | none | how often the agent read the cgroup tree again to find a container. In Kubernetes mode this is rare, see [Lost events](#lost-events) |
| `kubenpu_sched_ext_enabled` | gauge | none | 1 when the [sched_ext scheduler](sched-ext.md) is attached |
| `kubenpu_sched_ext_events_total` | counter | `event` | placement decisions of that scheduler |

The two `sched_ext` metrics exist only when the scheduler was started.

## Useful queries

GPU memory of each pod:

```promql
sum by (namespace, pod) (kubenpu_gpu_memory_allocated_bytes)
```

Average time of a job, with the time in the queue:

```promql
sum by (namespace, pod) (rate(kubenpu_job_inflight_seconds_total[5m]))
  / sum by (namespace, pod) (rate(kubenpu_jobs_total[5m]))
```

95th percentile of the time that a pod waits for the device:

```promql
histogram_quantile(0.95, sum by (namespace, pod, le) (rate(kubenpu_ioctl_duration_seconds_bucket{kind="wait"}[5m])))
```

Utilization of an Intel NPU, from 0 to 1:

```promql
rate(kubenpu_device_busy_seconds_total[5m])
```

Jobs per second of a TPU v5e, see [hardware.md](hardware.md#google-tpu):

```promql
sum by (namespace, pod) (rate(kubenpu_interrupts_total{vendor="tpu",vector="37"}[5m]))
```

Pods that used a device but sent no work for one hour:

```promql
time() - kubenpu_last_submit_timestamp_seconds > 3600
```

Failed calls by error:

```promql
sum by (namespace, pod, kind, errno) (rate(kubenpu_ioctl_errors_total[5m])) > 0
```

## Lost events

The agent does not estimate. A call that it saw but could not count is in
`kubenpu_events_dropped_total`:

| reason | cause |
|--------|-------|
| `not_pod` | the process is not in a pod. Normal for programs of the host, this is not a loss |
| `ringbuf_full` | too many calls, the agent could not keep up |
| `program_skipped` | the kernel did not run the eBPF program: it was already running on this CPU, or too many calls were inside the driver at once (only kretprobe). This is an upper limit, it can include calls that KubeNPU does not count |
| `not_indexed`, `container_not_found` | the container was gone before the agent found its name |
| `lookup_error` | the container runtime did not answer |
| `device_unknown` | the device is not known to the agent |
| `user_memory_unreadable` | the arguments of a driver call could not be read. Only with NVIDIA and `/dev/kfd` |

In Kubernetes mode a container can end right after its first call and is still counted. The
eBPF programs keep the path of its cgroup, and the container runtime still knows its pod.
For a TPU or another VFIO device the agent looks for the container only every 5 seconds,
see `KUBENPU_INTERVAL` in [Settings](installation.md#settings). A container there that ends
earlier can be in `not_indexed`.

This query shows real losses:

```promql
sum by (reason) (increase(kubenpu_events_dropped_total{reason!="not_pod"}[1h])) > 0
```

For VFIO devices one lost event can be many interrupts, the log has the number.
