# Installation

- [Requirements](#requirements)
- [Rights](#rights)
- [Helm](#helm)
- [Kustomize](#kustomize)
- [Tanka](#tanka)
- [Docker](#docker)
- [Settings](#settings)
- [Prometheus](#prometheus)
- [Dashboards](#dashboards)

## Requirements

- Linux 6.1 or newer on x86-64, with BTF (`/sys/kernel/btf/vmlinux` exists)
- cgroup v2 (`/sys/fs/cgroup/cgroup.controllers` exists). The systemd and the
  cgroupfs cgroup driver both work
- Kubernetes 1.25 or newer, and containerd or another container runtime with a CRI
  v1 socket. Without Kubernetes use the [host mode](host-mode.md)

[`kubenpuctl check`](kubenpuctl.md#check) tests a node and shows what is missing.

## Rights

The agent runs as root with the capabilities `BPF` and `PERFMON`. It is not
privileged. Some hardware needs more:

| hardware | Helm values |
|----------|-------------|
| Intel GPU, NVIDIA GPU, AMD GPU | none |
| Intel NPU, Qualcomm Cloud AI 100, Intel Gaudi, AMD Ryzen AI NPU | `mountAccel=true` |
| Intel GPU, AMD GPU and all NPUs, when `drm` is a kernel module | `sysAdmin=true` too |
| Google TPU and other VFIO devices | `sysAdmin=true`, `hostPID=true` |

`drm` is a kernel module for example on Debian, Proxmox and Ubuntu 26.04.
[`kubenpuctl check`](kubenpuctl.md#check) then says `drm_ioctl found in drm module BTF`,
and without `sysAdmin=true` the agent stops with an error. An NVIDIA GPU alone does not
need it, but a second graphics chip in `/dev/dri` does.

What the values do:

- `mountAccel=true` mounts `/dev/accel`. The directory must exist on every node where
  the agent runs, otherwise the pod does not start.
- `mountDri=false` is for nodes without `/dev/dri`. It is mounted by default, and the
  pod does not start when it is missing.
- `sysAdmin=true` adds the capability `SYS_ADMIN`. The kernel asks for it to attach
  fentry to a kernel module. VFIO is usually a module. With nvdriver it changes kprobe
  to fentry.
- `hostPID=true` lets the agent see which processes had a device open before it
  started. This matters after every restart or update of the agent:

| hardware | after an agent restart without `hostPID` | with `hostPID` |
|----------|------------------------------------------|----------------|
| Google TPU | running programs are not counted any more | interrupts are counted again |
| NVIDIA GPU | memory of all older containers is unknown | unknown only for processes that already had the GPU open |
| AMD GPU, ROCm | memory of a process is known after its next driver call | known at once |
| all | `kubenpu_device_open_at_start` is missing | it shows the pods |

`kubenpu_gpu_compute_units` of AMD GPUs needs a privileged agent. Nothing else needs
this:

```bash
--set securityContext.privileged=true --set securityContext.allowPrivilegeEscalation=true
```

What these rights mean for the security of the node is in
[SECURITY.md](../SECURITY.md#privileges-of-the-agent).

## Helm

```bash
helm install kubenpu oci://ghcr.io/jrzayev/charts/kubenpu \
  -n kubenpu --create-namespace
```

k3s has another path for the socket of the container runtime:

```bash
helm install kubenpu oci://ghcr.io/jrzayev/charts/kubenpu \
  -n kubenpu --create-namespace \
  --set config.criSocketPath=/run/k3s/containerd/containerd.sock
```

A node with a Google TPU and without `/dev/dri`:

```bash
helm install kubenpu oci://ghcr.io/jrzayev/charts/kubenpu \
  -n kubenpu --create-namespace \
  --set sysAdmin=true --set hostPID=true --set mountDri=false
```

One release has the same values on all its nodes. For different nodes install the
chart several times, each with another release name and `nodeSelector`.

From a clone of the repository use `deploy/helm` instead of the `oci://` address.

Look at the metrics:

```bash
kubectl -n kubenpu port-forward daemonset/kubenpu 8080:8080
curl -s localhost:8080/metrics | grep kubenpu_
```

## Kustomize

```bash
git clone https://github.com/jrzayev/kubenpu
cd kubenpu
kubectl apply -k deploy/kustomize/base
```

Options are components in `deploy/kustomize/components`:

| component | same as in Helm |
|-----------|-----------------|
| `accel` | `mountAccel=true` |
| `no-dri` | `mountDri=false` |
| `sys-admin` | `sysAdmin=true` |
| `host-pid` | `hostPID=true` |
| `servicemonitor` | `serviceMonitor.enabled=true` |
| `node-port` | `service.type=NodePort` |
| `sched-ext` | `config.schedExt=1` |
| `lsm` | `config.lsm=audit`, `config.lsmAllowNamespaces=default` |
| `lsm-before-1.30` | the same for Kubernetes older than 1.30 |

To use them, create `deploy/kustomize/my-cluster/kustomization.yaml`:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../base
components:
  - ../components/accel
  - ../components/servicemonitor
```

```bash
kubectl apply -k deploy/kustomize/my-cluster
```

The base expects the socket at `/run/containerd/containerd.sock`. For k3s change the
variable `KUBENPU_CRI_SOCKET_PATH` and the volume `cri-socket` with a patch, or use Helm.

## Tanka

```bash
cd deploy/tanka
tk env set environments/default --server=https://my-cluster:6443
tk apply environments/default
```

Settings are in `_config` in `environments/default/main.jsonnet`, with the same names
as in the Helm chart:

```jsonnet
(import 'kubenpu/kubenpu.libsonnet') + {
  _config+:: {
    namespace: 'kubenpu',
    mountAccel: true,
    config+: { criSocketPath: '/run/k3s/containerd/containerd.sock' },
  },
}
```

With the LSM mode on Kubernetes older than 1.30 set `appArmorAnnotation: true` too.
Helm does this itself.

## Docker

For a machine without Kubernetes, in [host mode](host-mode.md):

```bash
docker run --rm --name kubenpu \
  --cap-drop ALL --cap-add BPF --cap-add PERFMON \
  --pid host --cgroupns host -p 127.0.0.1:8080:8080 \
  -v /sys:/sys:ro -v /dev/dri:/dev/dri:ro \
  ghcr.io/jrzayev/kubenpu:latest -mode=host
```

- NPU: add `-v /dev/accel:/dev/accel:ro`.
- VFIO device, or Intel GPU, AMD GPU or NPU when `drm` is a kernel module: add
  `--cap-add SYS_ADMIN`, see [Rights](#rights).
- No `/dev/dri` on the machine: leave out `-v /dev/dri:/dev/dri:ro`.

## Settings

The agent reads environment variables. The Helm values set them:

| Helm value | variable | default | meaning |
|------------|----------|---------|---------|
| `config.criSocketPath` | `KUBENPU_CRI_SOCKET_PATH` | `/run/containerd/containerd.sock`, without Helm the path of k3s | socket of the container runtime |
| `config.intervalSeconds` | `KUBENPU_INTERVAL` | `5` | how often GPU memory, compute units and VFIO data are read |
| `config.queueSize` | `KUBENPU_QUEUE_SIZE` | `4096` | events that can wait in the agent. More events wait in the ring buffer of the kernel |
| `config.cacheTTLSeconds` | `KUBENPU_CACHE_TTL` | `60` | how long the name of a container is remembered |
| `config.criTimeoutSeconds` | `KUBENPU_CRI_TIMEOUT` | `5` | longest wait for the container runtime |
| `config.shutdownTimeoutSeconds` | `KUBENPU_SHUTDOWN_TIMEOUT` | `5` | longest wait for open requests at the end |
| `config.vfioPciIds` | `KUBENPU_VFIO_PCI_IDS` | empty | [other VFIO devices](hardware.md#other-vfio-devices), for example `8086:10c9` |
| `config.lsm` | `KUBENPU_LSM` | `off` | [access control](access-control.md) |
| `config.lsmAllowNamespaces` | `KUBENPU_LSM_ALLOW_NAMESPACES` | empty | |
| `config.lsmDenyNamespaces` | `KUBENPU_LSM_DENY_NAMESPACES` | empty | |
| `config.schedExt` | `KUBENPU_SCHED_EXT` | `0` | [sched_ext](sched-ext.md) |
| `config.schedHintTTLSeconds` | `KUBENPU_SCHED_HINT_TTL` | `30` | |
| `config.debug` | `KUBENPU_DEBUG` | `0` | `1` prints the full log of the eBPF verifier. The same as the flag `-debug` |
| `metrics.port` | `KUBENPU_PORT` | `8080` | port of `/metrics`, `/healthz` and `/readyz` |
| | `KUBENPU_HOST` | `0.0.0.0` | address to listen on |
| | `KUBENPU_MODE` | `k8s` | `k8s` or `host`. The same as the flag `-mode` |

A number that is not valid or not above 0 is ignored, and the default is used.

The paths in `/dev`, `/sys` and `/proc` have variables too, for a system with other
paths. They are in [`config.go`](../pkg/config/config.go), and all Helm values are in
[`values.yaml`](../deploy/helm/values.yaml).

## Prometheus

With the Prometheus Operator:

```bash
helm upgrade --install kubenpu oci://ghcr.io/jrzayev/charts/kubenpu \
  -n kubenpu --create-namespace \
  --set serviceMonitor.enabled=true
```

The ServiceMonitor adds the label `node` with the name of the node. The dashboards
use it to filter. Without the operator set it yourself:

```yaml
scrape_configs:
  - job_name: kubenpu
    static_configs:
      - targets: ["gpu-server:8080"]
        labels:
          node: gpu-server
```

When Prometheus finds the pods itself, take `node` from
`__meta_kubernetes_pod_node_name` and set `honor_labels: true`. Without it Prometheus
can rename the labels `namespace` and `pod` of the metrics to `exported_namespace` and
`exported_pod`.

`/metrics` has no password, see
[SECURITY.md](../SECURITY.md#metrics-are-not-protected).

## Dashboards

Import the files from [`boards/`](../boards) in Grafana:

| file | question |
|------|----------|
| `kubenpu-overview.json` | which devices are there, and which pods use them |
| `kubenpu-pod.json` | what does one pod do: calls, latency, jobs, errors, memory |
| `kubenpu-agent.json` | are the numbers complete, and what does the agent cost |

A click on a pod in the first dashboard opens it in the second one.

Set "Scrape interval" in the settings of the Prometheus data source to your real
interval. Grafana assumes 15 seconds when it is empty, and then short changes look
smoother than they are if you scrape more often.
