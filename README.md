# KubeNPU

[![ci](https://github.com/jrzayev/kubenpu/actions/workflows/ci.yml/badge.svg)](https://github.com/jrzayev/kubenpu/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/jrzayev/kubenpu)](https://github.com/jrzayev/kubenpu/releases)
[![license](https://img.shields.io/github/license/jrzayev/kubenpu)](LICENSE)
[![artifact hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubenpu)](https://artifacthub.io/packages/search?repo=kubenpu)

KubeNPU shows which pod uses which GPU, NPU or TPU on a Kubernetes node, and what it
does there: GPU memory, jobs and job time, driver calls, interrupts and errors. An
agent on every node reads this from the kernel with eBPF and exports it to
Prometheus. Applications, images and drivers stay as they are.

![Overview dashboard with two pods on two Intel GPUs](docs/images/overview.png)

Three devices: two Intel GPUs, used by a video encoder and an LLM, and an NPU that was
idle. The encoder sends 90 small jobs per second, the LLM only about 18, but the LLM
almost always has a job on its GPU (0.97 jobs in flight).

It answers questions like these:

- How much memory of a shared GPU does each pod have?
- How long do the jobs of a pod take, and how long does the pod wait for the device?
- Does the TPU really work, or is it only reserved?
- Which pod tried to open a device that it may not use?

**Contents:** [Quick start](#quick-start) · [Supported hardware](#supported-hardware) ·
[How it works](#how-it-works) · [What you see](#what-you-see) ·
[Access control](#access-control) · [Overhead](#overhead) · [Limits](#limits) ·
[Documentation](#documentation) · [Roadmap](#roadmap) · [License](#license)

## Quick start

You need Linux 6.1 or newer on x86-64 with BTF and cgroup v2.

### Kubernetes

```bash
helm install kubenpu oci://ghcr.io/jrzayev/charts/kubenpu \
  -n kubenpu --create-namespace
```

Some nodes need more:

| node | add |
|------|-----|
| k3s | `--set config.criSocketPath=/run/k3s/containerd/containerd.sock` |
| `drm` is a module, [`kubenpuctl check`](docs/kubenpuctl.md#check) says so (Debian, Proxmox, Ubuntu 26.04) | `--set sysAdmin=true` |
| NPU in `/dev/accel` | `--set mountAccel=true` |
| Google TPU | `--set sysAdmin=true --set hostPID=true` |
| no `/dev/dri` | `--set mountDri=false` |

Look at the metrics:

```bash
kubectl -n kubenpu port-forward daemonset/kubenpu 8080:8080
curl -s localhost:8080/metrics | grep kubenpu_
```

Then connect Prometheus and import the three Grafana dashboards, see
[docs/installation.md](docs/installation.md#prometheus). Kustomize, Tanka and all
settings are there too.

### Without Kubernetes

The agent also runs on a plain Linux server. It then shows systemd units and Docker
containers instead of pods. Download `kubenpu-agent-linux-amd64` from the
[releases page](https://github.com/jrzayev/kubenpu/releases):

```bash
chmod +x kubenpu-agent-linux-amd64
sudo ./kubenpu-agent-linux-amd64 -mode=host
```

More in [docs/host-mode.md](docs/host-mode.md).

## Supported hardware

| hardware | what you see for each pod | tested on | result |
|----------|---------------------------|-----------|--------|
| NVIDIA GPU | GPU memory, driver calls | L4 | equal to `nvidia-smi` to the MiB in 40 of 40 samples |
| AMD GPU with ROCm | GPU memory, driver calls | MI325X | equal to the driver to the byte |
| Google TPU | interrupts for each channel, DMA memory, open devices | TPU v5e | 60137 jobs, 60137 interrupts |
| Intel GPU, `i915` | jobs, job time, driver calls | UHD 620, Arrow Lake | 2637 submits, 2637 jobs |
| Intel GPU, `xe` | driver calls, requested memory | Arrow Lake | same counts as `bpftrace` |
| Intel NPU | jobs, job time, driver calls | Arrow Lake | 3800 submits, 3800 jobs |
| Qualcomm Cloud AI 100 | driver calls, requested memory | AI 100 Standard | 113255 inferences, 113255 submits |
| AMD GPU with Vulkan or VA-API | driver calls, requested memory | untested on real hardware | |
| Intel Gaudi, AMD Ryzen AI NPU | driver calls | untested on real hardware | |

Some drivers also report numbers for the whole device, for example busy time and
memory of an Intel NPU. Drivers, kernels, workloads and what is not visible:
[docs/hardware.md](docs/hardware.md).

## How it works

```
 pod         ffmpeg, ollama, PyTorch, JAX
                │  open, ioctl
                ▼
 kernel      driver: i915, xe, ivpu, nvidia, amdgpu, vfio
                │  eBPF program: who, which call, how long, how many bytes, which error
                ▼
 agent       cgroup of the process → container → pod and namespace
                │
                ▼
 /metrics    Prometheus → Grafana
```

A program talks to a GPU or NPU through calls to its kernel driver. KubeNPU attaches
small eBPF programs to the functions of the driver that receive these calls.

- Drivers of the kernel's DRM subsystem (Intel, AMD graphics and most NPUs) all go
  through one function, `drm_ioctl`. One hook is enough for them.
- NVIDIA, AMD ROCm and TPUs use other device files, so they have their own hooks.
- Every call carries the cgroup of its process. The agent finds the container in it
  and asks the container runtime for the pod. A new pod is found at its first call.

The agent does not estimate. A call that it could not count is reported as lost in
`kubenpu_events_dropped_total`.

## What you see

There are 23 metrics, all explained in [docs/metrics.md](docs/metrics.md), and three
dashboards. All pictures here are from real hardware.

![GPU memory of two pods on an NVIDIA L4](docs/images/nvidia-gpu-memory.png)

GPU memory of two pods that share one NVIDIA L4. `ollama` holds its model all the time,
`memory-steps` takes 1 GiB more every 30 seconds and then frees it.

![Jobs of two pods on Intel GPUs](docs/images/intel-gpu-jobs.png)

Jobs of the two pods from the first picture. One job of the LLM takes 52 ms, one job
of the video encoder 4 ms, with the time in the queue.

![Interrupts of a Google TPU by channel](docs/images/tpu-interrupts.png)

A JAX program on a TPU v5e with 50, 150 and 300 jobs per second. Channels 4 and 37 send
one interrupt for each job (their lines are at the same place), channel 1 sends two.

`kubenpuctl` shows the same on one machine without Kubernetes and Prometheus:
[docs/kubenpuctl.md](docs/kubenpuctl.md).

## Access control

Optional. The agent can stop pods from opening a device, with an allow list or a deny
list of namespaces:

```bash
helm upgrade --install kubenpu oci://ghcr.io/jrzayev/charts/kubenpu \
  -n kubenpu --create-namespace \
  --set config.lsm=enforce --set config.lsmAllowNamespaces=llm
```

A pod in another namespace then gets `operation not permitted`, also when it is
privileged. With `config.lsm=audit` nothing is stopped, only counted. The kernel must
have the BPF LSM active: [docs/access-control.md](docs/access-control.md).

## Overhead

- With real workloads on an L4, an MI325X and a TPU v5e the agent used 0.08% to 0.28%
  of one CPU core and at most 49 MiB of memory.
- With one LLM on an Intel Core Ultra 7 265 it used 1.5% of one core.
- With 8 pods with an LLM on 8 Qualcomm Cloud AI 100 cards it used 8.7% of one core and at
  most 26 MiB. This was before 0.3.2. At the same number of calls on the Intel machine 0.3.1
  used 4.3% and 6.6%, and 0.3.2 about 1%.
- Load test on the same Intel machine: at 1 million calls per second 0.3.2 used 46% of one
  core and lost none of 45 million calls. At 5.5 million calls per second an older version
  used 206%, and 29% of the calls were lost. All of them were counted as lost.

Cost of one call and a 2 hour test: [docs/overhead.md](docs/overhead.md).

## Limits

- Counting starts with the agent. What a pod did before is missing.
- NVIDIA, ROCm and TPU programs start their work without a driver call. For them
  there are no submits, no job time and no utilization.
- After an agent restart the GPU memory of NVIDIA programs that were already running
  is unknown. It is then not exported, and the log says so.
- New devices need an agent restart. The log names them:
  `new device 0000:00:15.0, restart the agent to monitor it`.
- NVIDIA and ROCm are usually traced with kprobe and kretprobe. The kernel then follows
  only a limited number of driver calls at the same time. Calls above it are counted as
  lost.
- Access control does not close files that are already open. After a reload of the
  driver there is a gap of up to 0.5 seconds.
- The number of calls is not utilization. Few long jobs can use a GPU more than many
  short ones.

## Documentation

| | |
|---|---|
| [Installation](docs/installation.md) | Helm, Kustomize, Tanka, Docker, rights, settings, Prometheus, dashboards |
| [Hardware](docs/hardware.md) | how each driver is traced, what is visible, test results |
| [Metrics](docs/metrics.md) | all metrics, useful queries, lost events |
| [Host mode](docs/host-mode.md) | without Kubernetes |
| [Access control](docs/access-control.md) | modes, lists, limits |
| [Overhead](docs/overhead.md) | cost of the agent, load tests |
| [kubenpuctl](docs/kubenpuctl.md) | check a machine, trace a program |
| [sched_ext](docs/sched-ext.md) | optional scheduler that keeps programs close to their device |
| [Security](SECURITY.md) | rights of the agent, how to report a problem |
| [Contributing](CONTRIBUTING.md) | build, tests, new hardware |

Does it work on your device? Please send a
[hardware report](https://github.com/jrzayev/kubenpu/issues/new?template=hardware-report.yml).

## Roadmap

1. nvdriver: the tracepoint `rm_alloc` for GPU memory was
   [merged](https://github.com/nvdriver/nvdriver/pull/3758) on 2026-12-31. KubeNPU does not use it, it works with
   fentry or kprobe. Since 2027-01-01 the default build of nvdriver has no tracepoints, they need
   `NV_RS_GPL_TRACEPOINTS=1`.
2. NVIDIA without kprobe: tracepoints in the official open driver, and a setting with
   the values `auto`, `tracepoint`, `fentry` and `kprobe`. kprobe stays.

## License

Copyright 2026 Javid Rzayev

The code is under the [Apache License 2.0](LICENSE). The eBPF programs in
[`bpf/`](bpf) are under the GPL, because they use kernel helpers that are only for GPL
programs.
