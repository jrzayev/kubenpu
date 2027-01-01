# Host mode

The agent also works on a machine without Kubernetes, for example a server with
Docker or with programs under systemd:

```bash
chmod +x kubenpu-agent-linux-amd64
sudo ./kubenpu-agent-linux-amd64 -mode=host
curl -s localhost:8080/metrics | grep kubenpu_
```

`kubenpu-agent-linux-amd64` is on the
[releases page](https://github.com/jrzayev/kubenpu/releases), or build it with
`make build` as `bin/agent`. `KUBENPU_MODE=host` does the same as the flag. To run it
in a container see [Docker](installation.md#docker).

As a systemd unit with only the rights that it needs:

```bash
sudo systemd-run --unit=kubenpu \
  --property=CapabilityBoundingSet="CAP_BPF CAP_PERFMON" \
  --setenv=KUBENPU_MODE=host --setenv=KUBENPU_HOST=127.0.0.1 \
  /usr/local/bin/kubenpu-agent-linux-amd64
```

Add `CAP_SYS_ADMIN` to the list of capabilities for a TPU or another VFIO device, and for
an Intel GPU, AMD GPU or NPU when `drm` is a kernel module (Debian, Proxmox, Ubuntu
26.04), see [Rights](installation.md#rights).

## Names

There is no pod, so the labels have another meaning:

| label | value |
|-------|-------|
| `namespace` | always `_host` |
| `pod` | the systemd unit of the process, from its cgroup |
| `container` | the name of the process, as in `/proc/<pid>/comm` |

How a cgroup becomes the label `pod`:

| last unit in the cgroup path | `pod` |
|------------------------------|-------|
| `cups.service` | `cups` |
| `docker-<64 characters>.scope` | `docker-` and the first 12 characters, as in `docker ps` |
| `session-2.scope` | `session-2` |
| `app-com.google.Chrome-3141.scope` | `com.google.Chrome` |
| none | `unknown` |

A process that gets a new name, for example with `exec`, has it from its next call on. A
process that has already ended keeps the name and the unit that it had at its last call,
also when the unit is gone.

For a TPU or another VFIO device the agent reads the name only every 5 seconds, see
`KUBENPU_INTERVAL` in [Settings](installation.md#settings). A process there that ends
before this has the container `unknown`. If its unit is gone too, its interrupts are lost
and counted as `not_indexed`, see [Lost events](metrics.md#lost-events).

## Example

A Python program with 4096 MiB on an NVIDIA L4, in the unit `hwtest-a.service`:

```
kubenpu_gpu_memory_allocated_bytes{container="python3",device="",namespace="_host",pod="hwtest-a",vendor="nvidia"} 4.490002432e+09
```

`nvidia-smi` showed the same, 4282 MiB. A similar program with PyTorch on an AMD
MI325X:

```
kubenpu_gpu_memory_allocated_bytes{container="python3",device="0000:83:00.0",namespace="_host",pod="hwtest-a",vendor="amdgpu"} 5.894930432e+09
```

A Docker container keeps the id from `docker ps`. This one ran in a VM with a stub
driver:

```
CONTAINER ID   COMMAND                  STATUS
41f26b83627f   "/soak/final/caller …"   Up 15 seconds

kubenpu_ioctl_total{container="caller",device="0000:00:12.0",kind="submit",namespace="_host",pod="docker-41f26b83627f",vendor="i915"} 2546
```

## Differences to Kubernetes

- No container runtime is needed, the agent does not use its socket.
- [Access control](access-control.md) does not work, because it needs namespaces. The
  agent stops with an error when it is on.
- `kubenpu_device_open_at_start` works without a setting, because the agent sees all
  processes. In a Docker container it needs `--pid host`.
