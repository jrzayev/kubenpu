# kubenpuctl

A command line tool for one machine. It needs no cluster and no running agent:

| command | question | rights |
|---------|----------|--------|
| [`check`](#check) | can this machine run the agent | none, root for all checks |
| [`devices`](#devices) | which devices are there | none |
| [`trace`](#trace) | which process uses a device now | root |

`kubenpuctl-linux-amd64` is on the
[releases page](https://github.com/jrzayev/kubenpu/releases), or build it with
`make build` as `bin/kubenpuctl`.

## check

```bash
sudo kubenpuctl check
```

On a machine with an NVIDIA L4:

```
CHECK           STATUS  DETAIL
kernel          ok      7.0.0-1021-gcp
cgroup v2       ok      /sys/fs/cgroup
kernel BTF      ok      /sys/kernel/btf/vmlinux
drm_ioctl hook  ok      drm_ioctl found in vmlinux BTF
bpf features    ok      fentry, ring buffer and bpf_ktime_get_tai_ns supported
bpf lsm         ok      bpf is an active LSM
privileges      ok      root
nvidia hooks    ok      nvidia_unlocked_ioctl: kprobe expected; uvm_unlocked_ioctl_entry: kprobe expected
devices         ok      1 found, 1 supported

DRIVER  VENDOR  ADDRESS       NODES                NUMA  STATUS
nvidia  nvidia  0000:00:03.0  195:0,226:0,226:128  0     ok
```

- `fail` means that the agent cannot work, and the command ends with an error.
  `warn` means that a part is missing, for example `bpf lsm` for
  [access control](access-control.md).
- `drm_ioctl found in vmlinux BTF` means that `drm` is built into the kernel. With
  `found in drm module BTF` it is a module, and the agent needs `sysAdmin=true`.
- The lines `vfio hooks`, `nvidia hooks`, `kfd hooks` and `kfd files` are there only
  when the machine has such a device.
- A device in `/dev/accel` with another major number than 261 is a warning: its
  driver may not go through `drm_ioctl`.

## devices

```bash
kubenpuctl devices
```

The same machine as above:

```
DRIVER  PCI ID     ADDRESS       NODES                VENDOR  NUMA  HOOK
nvidia  10DE:27B8  0000:00:03.0  195:0,226:0,226:128  nvidia  0     kprobe (expected)
```

It reads only sysfs. `-` in the column VENDOR means that KubeNPU found the device but
has no support for it.

## trace

It loads the same eBPF programs as the agent and counts for 10 seconds. The agent can
run at the same time. Start a program on the device while it runs:

```bash
sudo kubenpuctl trace --duration 15s
```

PyTorch on an AMD MI325X:

```
PID   COMM     DEVICE  VENDOR  IOCTL  KIND   COUNT
5351  python3  kfd     amdgpu  0x16   alloc  1
5351  python3  kfd     amdgpu  0x18   -      1

DEVICE  VENDOR  SUBMIT  ALLOC  WAIT  UNMAPPED
kfd     amdgpu  -       1      0     1

PID   COMM     VENDOR  GPU           GPU MEMORY BYTES  BUSY COMPUTE UNITS
5351  python3  amdgpu  0000:83:00.0  1652006912        0
```

JAX on a Google TPU v5e, 500 jobs:

```
PID   COMM     DEVICE        VENDOR  OPEN  INTERRUPTS  PROCESS DMA BYTES
5962  python3  0000:00:05.0  tpu     yes   2004        unknown

PID   COMM     DEVICE        CHANNEL  INTERRUPTS
5962  python3  0000:00:05.0  1        1004
5962  python3  0000:00:05.0  4        500
5962  python3  0000:00:05.0  37       500
```

- `?` in the column COMM: the program ended before `trace` could read its name. This is
  only possible on a TPU or another VFIO device, where the name is read every 500 ms.
- `UNMAPPED` counts calls that are not submit, alloc or wait.
- `GPU MEMORY BYTES` is the largest size during the trace, read every 500 ms.
- `unknown`: the program opened the device before the trace started.
- `(core)` after a number in the column IOCTL marks calls that all DRM drivers share.

| flag | meaning |
|------|---------|
| `--duration` | how long to trace, from `1s` to `1h`, default `10s` |
| `--all` | also count calls without a kind, and devices without support. Use it for a [hardware report](https://github.com/jrzayev/kubenpu/issues/new?template=hardware-report.yml) |
| `--debug` | print the full log of the eBPF verifier |

Without root it needs `CAP_BPF` and `CAP_PERFMON`, and `CAP_SYS_ADMIN` when `drm` or
`vfio` is a kernel module.
