# KubeNPU

**Per-pod visibility into NPU and accelerator usage on Kubernetes.**

KubeNPU counts accelerator calls per pod with eBPF and exports them to Prometheus.

![Per-pod ioctl counters for an ffmpeg pod on an Intel iGPU](docs/images/metrics-igpu-ffmpeg.png)

## How it works

Every DRM and accel driver routes userspace through one kernel function,
`drm_ioctl`. The agent attaches a fentry program there and filters in-kernel:

```
ffmpeg in a pod
  └─ ioctl(fd, DRM_IOCTL_I915_GEM_EXECBUFFER2)
       └─ drm_ioctl()
            └─ fentry program
                 ├─ filp->f_inode->i_rdev  →  226:128
                 ├─ devices[226:128]       →  vendor id, or drop
                 ├─ cmd & 0xff             →  0x69
                 ├─ ioctls[vendor, 0x69]   →  kind=submit, or drop
                 └─ ringbuf ← {timestamp, cgroup_id, tgid, cmd, major, minor, kind}
```

Both maps are filled by Go before the program is attached: device discovery
walks `/dev/dri` and sysfs, the vendor is matched by driver name, and its ioctl
table is uploaded. More than half the calls never reach userspace.

Userspace then turns `cgroup_id` into a pod name:

```
cgroup_id 117316
  → /sys/fs/cgroup/kubepods.slice/.../cri-containerd-079adc….scope
    → CRI ContainerStatus
      → default / ffmpeg-vaapi-test / ffmpeg
```

The cgroup index is rebuilt on a miss, not on a timer: a pod created after
startup is picked up within one event.

This works identically across vendors because ioctl **numbers** are frozen uAPI.
Unlike kernel function names, they do not change between releases.

## Metrics

```
kubenpu_ioctl_total{pod,namespace,container,device,vendor,kind="submit|alloc|wait"}
kubenpu_device_info{device,vendor,driver,pci_id,numa_node}
kubenpu_events_dropped_total{reason}
kubenpu_cgroup_index_rebuilds_total
```

`device` is the PCI address, which survives reboots. `card1` does not, because
its minor number can change. The node name is in `kubenpu_device_info`.

Counts are exact, never estimated. They are call counts, not utilization: on
Intel UHD 620 a workload with 4× more submissions used 7× less device time.

Counting starts with the agent, not with the pod. Anything a pod did before
that is missing, mostly `kind="alloc"`, which happens once at startup. The same
applies after every DaemonSet rollout.

## sched_ext placement hints

Optional and off by default. On a node with more than one NUMA node, the agent
can load a `sched_ext` scheduler that runs each process on CPUs local to the
accelerator it uses, without changing the application.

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

Each node has one vtime-ordered queue shared by all tasks, so fairness between
hinted and other tasks is kept. A hint does not hold a task back while a CPU
is idle: if the accelerator's node is busy, the task runs elsewhere and counts
as `hint_spill`, and any CPU that runs out of work takes queued tasks from
other nodes. A hinted task that keeps running on another node without sleeping
moves to an idle CPU on the accelerator's node when its slice ends
(`hint_migrate`).

Enable it with `config.schedExt=1` in Helm, the `components/sched-ext`
Kustomize component, or `KUBENPU_SCHED_EXT=1`.

The agent does not load the scheduler when fewer than two NUMA nodes have CPUs,
when no supported device reports a NUMA node, or when another `sched_ext`
scheduler is active. It logs the reason and keeps exporting metrics. If the
kernel stops the scheduler, for example after CPU hotplug or a stall, the node
falls back to the default scheduler and the agent logs the exit reason.

While it is loaded, every `SCHED_NORMAL` task on the node runs under it, and
cgroup `cpu.max` and `cpu.weight` are not enforced: pod CPU limits and requests
have no effect on CPU time.

```
kubenpu_sched_ext_enabled
kubenpu_sched_ext_events_total{event="hint_idle|hint_spill|hint_queued|hint_migrate|direct|queued|steal"}
```

Requires Linux 6.15+ with `CONFIG_SCHED_CLASS_EXT=y`.

## Quick test

### Docker, single host

```shell
docker build -t kubenpu-local .

docker run --rm --name kubenpu --privileged \
  -p 127.0.0.1:8080:8080 \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /sys:/sys:ro -v /dev:/dev:ro \
  -v /run/k3s/containerd:/run/k3s/containerd:ro \
  kubenpu-local
```

```shell
curl -s localhost:8080/metrics | grep kubenpu_
```

`--privileged` is only for the quick test. In Kubernetes the agent runs with
`CAP_BPF` and `CAP_PERFMON`.

### Locally, without a container

```shell
make build
sudo ./bin/agent -debug
```

`-debug` turns on the full verifier log - without it a rejected program prints
two useless lines.

To check what the agent sees before touching the kernel:

```shell
make build-kubenpuctl
./bin/kubenpuctl devices
```

```
DRIVER  PCI ID     ADDRESS       NODES          VENDOR
i915    8086:5917  0000:00:02.0  226:1,226:128  i915
```

This reads sysfs only and needs no privileges. If your device shows up with
`-` in the VENDOR column, KubeNPU found the hardware but has no implementation
for it yet.

![kubenpuctl devices showing a supported i915 iGPU](docs/images/kubenpuctl-devices-igpu-ffmpeg.png)

### Testing a node without Kubernetes

`kubenpuctl check` tells you whether the node can run the agent: kernel
version, cgroup v2, BTF, the `drm_ioctl` hook and which devices have a vendor.
Run it as root to also probe the eBPF features. It exits with an error if a
check fails.

```shell
sudo ./bin/kubenpuctl check
```

```
CHECK           STATUS  DETAIL
kernel          ok      7.0.0-14-generic
cgroup v2       ok      /sys/fs/cgroup
kernel BTF      ok      /sys/kernel/btf/vmlinux
drm_ioctl hook  ok      drm_ioctl found in drm module BTF
bpf features    ok      fentry, ring buffer and bpf_ktime_get_tai_ns supported
privileges      ok      root
devices         ok      1 found, 1 supported

DRIVER  VENDOR  ADDRESS       NODES          NUMA  STATUS
i915    i915    0000:00:02.0  226:1,226:128  -1    ok
```

A device node under `/dev/accel` with a major number other than 261 is a
warning: its driver registers its own character device and may not go
through `drm_ioctl`.

`kubenpuctl trace` loads the same eBPF program as the agent and counts ioctls
per process for a few seconds. It needs root, but no cluster and no CRI. Start
a workload on the device while it runs.

```shell
sudo ./bin/kubenpuctl trace --duration 15s
```

```
PID    COMM    DEVICE        VENDOR  IOCTL  KIND    COUNT
48211  ffmpeg  0000:00:02.0  i915    0x69   submit  1520
48211  ffmpeg  0000:00:02.0  i915    0x6c   wait    1498
48211  ffmpeg  0000:00:02.0  i915    0x5b   alloc   36

DEVICE        VENDOR  SUBMIT  ALLOC  WAIT  UNMAPPED
0000:00:02.0  i915    1520    36     1498  0
```

`--all` also counts the ioctls KubeNPU does not map, and devices without a
vendor. Use it to check that a vendor's mapping matches what the userspace
stack really calls. IOCTL numbers marked `(core)` are generic DRM ioctls shared
by all drivers.

### Using your own vmlinux.h

`bpf/vmlinux.h` is checked in and works on any kernel with BTF, since the
program is CO-RE and relocates field offsets at load time. To regenerate it
from your own kernel:

```shell
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
make generate
make build
```

### Kubernetes

#### Helm
```shell
helm install kubenpu deploy/helm -n kubenpu --create-namespace
```

```shell
kubectl -n kubenpu port-forward daemonset/kubenpu 8080:8080
curl -s localhost:8080/metrics | grep kubenpu_ioctl_total
```

Set `serviceMonitor.enabled=true` if you run the Prometheus Operator.

#### Kustomize

```shell
kubectl apply -k deploy/kustomize/base
```

Optional components: `deploy/kustomize/components/servicemonitor`,
`deploy/kustomize/components/accel` and `deploy/kustomize/components/sched-ext`.

#### Grafana Tanka

```shell
cd deploy/tanka
tk env set environments/default --server=<api-server-url>
tk apply environments/default
```

Override `_config` in `environments/default/main.jsonnet`, same keys as Helm `values.yaml`.

## Requirements

- Linux 6.1+ with BTF (`CONFIG_DEBUG_INFO_BTF=y`)
- cgroup v2, with either the systemd or the cgroupfs cgroup driver
- a CRI v1 runtime, socket reachable by the agent

Check that the node uses cgroup v2:

```shell
ls /sys/fs/cgroup/cgroup.controllers
```

Both kubelet cgroup drivers are supported: `kubepods.slice` under
`/sys/fs/cgroup` is the systemd driver, plain `kubepods` is cgroupfs.

## Tested Hardware

| driver | device                | ioctls              | status    | hardware                   | kernel      | cluster                                    | workload               |
|--------|-----------------------|---------------------|-----------|----------------------------|-------------|--------------------------------------------|------------------------|
| `i915` | Intel iGPU            | submit, alloc, wait | validated | Intel UHD 620, `8086:5917` | 7.0, Ubuntu | k3s, containerd, cgroup v2, systemd driver | `ffmpeg`, `h264_vaapi` |
| `i915` | Intel iGPU | submit, alloc, wait | validated | Intel UHD 620, `8086:5917` | 7.0, Ubuntu 26.04 (Proxmox KVM guest, VFIO) | kubeadm v1.37, containerd 2.2, cgroup v2, cgroupfs driver | `ffmpeg`, `h264_vaapi` |
| `ivpu` | Intel NPU, Core Ultra | submit, alloc, wait | validated | Intel Arrow Lake NPU, `8086:ad1d` | 7.0, Ubuntu 24.04 (KVM guest, VFIO, `force_snoop=1`) | k3s, containerd, cgroup v2, systemd driver | OpenVINO `benchmark_app -d NPU` |
| `qaic` | Qualcomm Cloud AI 100 | submit, alloc, wait | untested  | - | - | - | - |
| `habanalabs` | Intel Gaudi | submit, wait | untested  | - | - | - | - |
| `xe` | Intel GPU, Xe driver | submit, alloc, wait | untested  | - | - | - | - |
| `amdxdna` | AMD Ryzen AI NPU | submit, alloc, wait | untested  | - | - | - | - |
| `amdgpu` | AMD GPU | submit, alloc, wait | untested  | - | - | - | - |

`qaic`, `habanalabs` and `amdxdna` devices only have a `/dev/accel` node:
enable `mountAccel=true` in Helm or the `components/accel` Kustomize
component, otherwise they are not found.

`habanalabs` has no `alloc`: one ioctl, `HL_MEMORY`, allocates, frees and maps
memory, so its number alone cannot tell them apart.

`amdgpu` covers Vulkan, OpenGL and VA-API. ROCm and HIP go through
`/dev/kfd`, not `drm_ioctl`, so they are not counted.


## NVIDIA is not supported

CUDA does not go through `drm_ioctl`, so nothing KubeNPU does applies to it.
Use [DCGM exporter](https://github.com/NVIDIA/dcgm-exporter).

## Adding your hardware

Copy `pkg/hw/ivpu/` and fill in the numbers from the kernel's uapi header.
Then run `sudo kubenpuctl trace --all` with a real workload, to see which of
those numbers the userspace stack calls.

## Roadmap

- Validate `qaic`, `habanalabs`, `xe`, `amdxdna` and `amdgpu` on real hardware.
- Google TPU. Its driver does not use `drm_ioctl`, so it needs a different
  hook. This is still being researched.
- BPF LSM, so KubeNPU could also allow or block a pod's access to a
  device, not only observe it.

## License

Apache 2.0. The eBPF program under `bpf/` is GPL the helpers it uses are
GPL-only, and the program will not load otherwise.
