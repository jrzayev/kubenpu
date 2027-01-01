# Hardware

What KubeNPU sees depends on the driver. This page says for each driver how it is
traced, what is visible, what is not, and what was tested. "Tested" means a real
workload on the real device. The tests for the L4, the MI325X, the TPU and the
Cloud AI 100 are scripts in [`hack/hwtest`](../hack/hwtest).

| hardware | driver | status |
|----------|--------|--------|
| [Intel GPU](#intel-gpu-i915) | `i915` | tested |
| [Intel GPU](#intel-gpu-xe) | `xe` | tested |
| [Intel NPU](#intel-npu) | `intel_vpu`, vendor `ivpu` | tested |
| [NVIDIA GPU](#nvidia-gpu) | `nvidia` | tested |
| [NVIDIA GPU, nvdriver](#nvidia-gpu-with-nvdriver) | `nvidia_rs` | tested |
| [AMD GPU, ROCm](#amd-gpu-rocm) | `amdgpu`, `/dev/kfd` | tested |
| [AMD GPU, Vulkan and VA-API](#amd-gpu-vulkan-and-va-api) | `amdgpu`, `/dev/dri` | untested on real hardware |
| [Google TPU](#google-tpu) | `vfio-pci` | tested |
| [Other VFIO devices](#other-vfio-devices) | `vfio-pci` | tested |
| [Qualcomm Cloud AI 100](#qualcomm-cloud-ai-100) | `qaic` | tested |
| [Intel Gaudi](#other-npus) | `habanalabs` | untested on real hardware |
| [AMD Ryzen AI NPU](#other-npus) | `amdxdna` | untested on real hardware |

The rights that the agent needs for each driver are in
[installation.md](installation.md#rights).

## Intel GPU, i915

**How.** One fentry and one fexit program on `drm_ioctl`. Jobs come from the
tracepoints `i915_request_add` and `dma_fence_signaled`.

**Visible.** Submit, alloc and wait calls with time, errors and requested bytes.
Finished jobs and the time from submit to finish.

**Not visible.** GPU memory in use and utilization.

| device | system | workload | result |
|--------|--------|----------|--------|
| UHD 620, `8086:5917` | Linux 7.0, Ubuntu 26.04, kubeadm v1.37.1 | `ffmpeg`, `h264_vaapi` | 2637 submits = 2637 jobs |
| Arrow Lake iGPU, `8086:7d67` | Linux 6.12, Debian 13, k3s | LLM in OpenVINO Model Server | 828 submits = 828 jobs |

**Limits.** A job ends when the driver signals its fence. If nothing waits for the
job, this can be later than the GPU finished.

## Intel GPU, xe

**How.** The same two programs on `drm_ioctl`.

**Visible.** Submit, alloc and wait calls with time, errors and requested bytes.
Waits include the `SYNCOBJ` calls that Vulkan uses.

**Not visible.** Jobs and job time, GPU memory in use, utilization.

Tested on an Arrow Lake iGPU, `8086:7d67`, Linux 6.12, host mode, with `vkcube`.
`bpftrace` counted the same calls at the same time:

| | KubeNPU and bpftrace |
|---|---|
| submits | 4005 |
| allocs | 27 |
| waits | 17994 |
| requested bytes | 8970240 |

## Intel NPU

**How.** The same two programs on `drm_ioctl`. Jobs come from the `job` tracepoint
of the driver on Linux 6.14+, on older kernels from the `dma_fence` tracepoints. Busy
time and memory are files of the driver in sysfs.

**Visible.** Submit, alloc and wait calls, finished jobs and job time per pod. Busy
time (Linux 6.11+) and used memory (Linux 6.15+) of the whole NPU.

**Not visible.** Memory of one pod.

Tested on an Arrow Lake NPU, `8086:ad1d`:

| system | workload | result |
|--------|----------|--------|
| Linux 6.12 (`dma_fence`) and 7.3.5 (`job` tracepoint), k3s | LLM | 3800 submits = 3800 jobs |
| Linux 7.0, Ubuntu 24.04 in a KVM guest, NPU passed through with `force_snoop=1`, k3s | OpenVINO `benchmark_app -d NPU` | submits, allocs and waits are counted |

On Linux 7.3.5 the driver reported this memory:

| moment | used memory |
|--------|-------------|
| no model | 68.7 MB |
| model loaded | 3.15 GB |
| after an answer | 3.35 GB |
| pod deleted | 68.7 MB |

100 tokens took 9.57 seconds of busy time.

## NVIDIA GPU

For the official driver. Tested with its open kernel module, not with the closed one.

**How.** Programs on `nvidia_unlocked_ioctl`, `nvidia_close` and
`uvm_unlocked_ioctl_entry`. The modules of the official driver usually have no BTF,
so the agent uses kprobe and kretprobe. With module BTF and `SYS_ADMIN` it uses
fentry. `kubenpuctl check` shows which one to expect.

GPU memory is the sum of the sizes in the allocation calls, minus what was freed.
When a file is closed or a process ends, its memory is removed.

**Visible.** GPU memory per container. All driver calls with time and errors.

**Not visible.** CUDA launches. The program writes them to the GPU itself, without
the driver: we counted 1 ioctl for 173992 launches. So there are no submits, no
jobs and no utilization. For utilization of the whole GPU use the
[DCGM exporter](https://github.com/NVIDIA/dcgm-exporter).

Tested on an L4, `10DE:27B8`, driver 580.196.07, CUDA 13.0, Linux 7.0, Ubuntu 24.04,
in k3s v1.37.4 and in host mode, traced with kprobe:

| program | KubeNPU | nvidia-smi |
|---------|---------|------------|
| `cuMemAlloc` of 4096 MiB | 4282 MiB | 4282 MiB |
| `cuMemAlloc` of 2048 MiB | 2234 MiB | 2234 MiB |
| `cuMemAlloc` of 1024 MiB | 1210 MiB | 1210 MiB |
| ollama with `qwen3:4b` | 3246 MiB | 3246 MiB |

A CUDA program has 186 MiB before its first allocation. During 10 minutes with two
pods both numbers were compared 40 times, and they were equal to the MiB every time.

**Limits.**

- After an agent restart the memory of processes that already had the GPU open is
  unknown. Without `hostPID=true` this is so for every container that is older than
  the agent. The memory is then not exported, and the log says why:

  ```
  nvidia: GPU memory of process 6757 in hwtest/hwtest-a/worker is unknown: it opened the device before the agent started
  ```

- kretprobe follows only a limited number of calls at the same time, the kernel sets
  this limit. Calls above it are counted as `program_skipped`.
- When the driver is loaded again, the agent traces it again. From the test in host
  mode:

  ```
  2026/12/30 11:03:54 nvidia: module nvidia unloaded
  2026/12/30 11:04:01 nvidia: module nvidia traced with kprobe/kretprobe: nvidia_unlocked_ioctl (no module BTF)
  ```

## NVIDIA GPU with nvdriver

[nvdriver](https://github.com/nvdriver/nvdriver) is an open driver in Rust. Its
module `nvidia_rs` has BTF, so fentry works when the agent has `SYS_ADMIN`. Without
it the agent uses kprobe. What is visible is the same as with the official driver.

Tested on the same L4 with nvdriver 0.4.0 in host mode:

| allocated | KubeNPU | nvidia-smi | tracepoint `rm_alloc` |
|-----------|---------|------------|-----------------------|
| 4096 MiB | 4282 MiB | 4282 MiB | 4294967296 bytes |
| 2048 MiB | 2234 MiB | 2234 MiB | 2147483648 bytes |

The tracepoint shows only the allocation itself. For the same allocation KubeNPU
counted the same bytes.

**Limits.**

- KubeNPU does not use the tracepoint, it works with fentry or kprobe. The tracepoint
  was merged on 2026-12-31 ([#3758](https://github.com/nvdriver/nvdriver/pull/3758)).
  Since 2027-01-01 ([#5247](https://github.com/nvdriver/nvdriver/pull/5247)) the default
  build of nvdriver has no tracepoints, they need `NV_RS_GPL_TRACEPOINTS=1`.
- nvdriver cannot start an L4 alone
  ([#3765](https://github.com/nvdriver/nvdriver/issues/3765)). The test used a
  workaround.

## AMD GPU, ROCm

ROCm and HIP use `/dev/kfd`, not `/dev/dri`.

**How.** Programs on `kfd_ioctl`, kprobe or fentry as for NVIDIA. The memory of each
process is a file of the driver in `/sys/class/kfd/kfd/proc`. The agent reads it and
finds the pod of the process.

**Visible.** GPU memory per container and GPU. Allocations, waits and all other
driver calls with time and errors. Number of compute units.

**Not visible.** Started kernels. The program writes them to the GPU itself, so
there are no submits and no jobs.

Tested on an MI325X, `1002:74B9`, amdgpu 7.2.3, ROCm 10.2.0, PyTorch 2.15.0, Linux
6.8, Ubuntu 24.04, in k3s v1.37.4 and in host mode, traced with kprobe:

| allocated | counted bytes | memory of the process | the same file of the driver |
|-----------|---------------|-----------------------|-----------------------------|
| 4096 MiB | 4294967296 | 5894930432 | 5894930432 |
| 2048 MiB | 2147483648 | 2673704960 | 2673704960 |

The sum of both pods was always 287 MiB below `mem_info_vram_used`, the used memory
of the whole GPU.

![GPU memory of two pods on an AMD MI325X](images/amd-gpu-memory.png)

Two PyTorch pods on the MI325X during 10 minutes. `pytorch-train` holds 17.1 GiB all
the time, `pytorch-steps` takes 8 GiB more every 30 seconds, up to 40.5 GiB, and then
frees it.

**Limits.**

- Busy compute units are not verified: in this test the driver itself reported 0
  while the GPU worked.
- In Kubernetes the driver hides its list of GPUs from a pod that may not open them.
  `kubenpu_gpu_compute_units` is then missing, and with more than one GPU also the
  PCI addresses in the label `device`. Both need a privileged agent, see
  [installation.md](installation.md#rights). The memory is right without it. In host
  mode the agent reported 304 compute units, the same as `rocminfo`.
- After an agent restart the memory of a process that already had the GPU open is
  known after its next driver call, with `hostPID=true` at once.

## AMD GPU, Vulkan and VA-API

Vulkan, OpenGL and VA-API use `/dev/dri` and `drm_ioctl`, the same way as Intel
GPUs. Submit, alloc and wait calls are counted, and the used memory of the whole GPU
comes from the driver. Untested on real hardware.

**Limits.** A GPU that is split into partitions has more device files in `/dev/dri`, one
for each partition. Calls through them are not counted.

## Google TPU

A TPU has no kernel driver of its own. The program drives it directly through
`vfio-pci`.

**How.** Programs on the VFIO functions that open and close a device, map memory for
DMA and set up interrupts, and on the interrupt handler. Every PCI device of Google
that is bound to `vfio-pci` gets the vendor `tpu`.

**Visible.** Processes that hold the TPU, their DMA memory, and interrupts for each
channel.

**Not visible.** Jobs themselves, TPU memory in use, utilization.

Tested on a TPU v5e, `1AE0:0063`, JAX 0.12.2, Linux 6.8, Ubuntu 22.04, in k3s v1.37.4
and in host mode. 60137 jobs in 10 minutes gave:

| channel | interrupts | per job |
|---------|------------|---------|
| 1 | 120743 | 2 |
| 4 | 60137 | 1 |
| 37 | 60137 | 1 |

So channel 37 counts jobs on this TPU. Google does not document the channels, and
another TPU or another version of the software can use other ones. Copies without a
job also cause interrupts: 100 copies were 400 interrupts on channel 1.

At 50, 150 and 300 jobs per second all numbers were equal to `/proc/interrupts`. The
DMA memory was 4565024768 bytes, the kernel reports 4565028864 locked bytes for the
process.

**Limits.**

- Without `hostPID=true` a program that runs during an agent restart is not counted
  any more until it opens the TPU again.
- With `hostPID=true` interrupts are counted again after the restart, but the DMA
  memory is unknown until the program opens the TPU again.
- Open devices and DMA memory are read from the VFIO group interface. A program that
  uses the newer `iommufd` interface is not in these two metrics.
- Only MSI and MSI-X interrupts are counted.

## Other VFIO devices

The agent ignores other devices behind `vfio-pci`, because they often belong to
virtual machines. To trace one, give its PCI id:

```bash
helm upgrade --install kubenpu oci://ghcr.io/jrzayev/charts/kubenpu \
  -n kubenpu --create-namespace \
  --set sysAdmin=true --set hostPID=true \
  --set config.vfioPciIds=8086:10c9
```

The metrics are the same as for a TPU, with `vendor="vfio"`.

Tested in host mode on Proxmox, Linux 7.0, with a real Intel UHD 620, `8086:5917`, that
was passed to a VM. `ffmpeg` ran in the VM:

| | result |
|---|---|
| interrupts | 9016 in the VM, on the host and in KubeNPU |
| DMA memory | 3510824960 bytes in KubeNPU and in `bpftrace` |

It was also tested with the emulated devices `edu` and `igb` of QEMU.

## Qualcomm Cloud AI 100

**How.** The same two programs on `drm_ioctl` as for Intel GPUs.

**Visible.** Submit, alloc and wait calls with time, errors and requested bytes.

**Not visible.** Jobs and job time, card memory in use, utilization.

Tested on AWS dl2q.24xlarge with 8 AI 100 Standard cards, `17CB:A100`, upstream driver
`qaic`, Linux 7.0, Ubuntu 24.04, in k3s v1.37.4 and in host mode. The workload was
SmolLM2-135M-Instruct with the SDK image `cloud_ai_inference_ubuntu22:1.19.6.0`. 8 pods
ran for 10 minutes, one card for each pod. `bpftrace` counted the same calls at the same
time:

| | KubeNPU and bpftrace |
|---|---|
| submits on cards 0 to 7 | 3615, 6627, 9639, 12651, 15663, 18674, 21687, 24699 |
| submits on all cards | 113255 |
| allocs of each pod | 123 |
| requested bytes of each pod | 6095640 |

The pods made 113255 inferences, so one inference was one submit. There were as many waits
as submits, and no event was lost. The numbers were right again after a restart of the
agent, a reload of the driver and a reboot.

The agent ran with `CAP_BPF` and `CAP_PERFMON` in host mode and with `mountAccel=true` in
k3s. It did not need `sysAdmin=true`, because this kernel has `drm_ioctl` in the BTF of
vmlinux.

![Submits of 8 pods on 8 Qualcomm Cloud AI 100 cards](images/qualcomm-calls.png)

The 8 pods during these 10 minutes. Each pod has its own card and its own load, from
`smollm-0` at the bottom to `smollm-7` at the top.

**Limits.**

- It was tested with one model and with one pod on each card.
- The requested bytes are buffers that carry data to the card and back. The memory of the
  model on the card is not in them.

**Firmware on AWS DL2q.** With the public firmware 1.20.2.7 from the Ubuntu package none
of the 8 cards started. With the firmware 1.19.6.0 from the AWS image for these cards all
8 started, so use that one. In the AWS image `fw5.bin` is signed with a key of AWS, in the
public firmware with a test key of Qualcomm.

## Other NPUs

Intel Gaudi and AMD Ryzen AI NPUs go through `drm_ioctl`. The code for them is there and
has unit tests, but it never ran on the real devices.

| vendor | submit | alloc | wait |
|--------|--------|-------|------|
| `habanalabs` | yes | no | yes |
| `amdxdna` | yes | yes | yes |

`habanalabs` has no `alloc`: the driver uses one call to allocate, free and map
memory, and its number does not say which one it is.

If you have such a device, please send a
[hardware report](https://github.com/jrzayev/kubenpu/issues/new?template=hardware-report.yml).
It takes two commands, [`kubenpuctl check` and `kubenpuctl trace --all`](kubenpuctl.md).
To add a new driver see [CONTRIBUTING.md](../CONTRIBUTING.md#new-hardware).
