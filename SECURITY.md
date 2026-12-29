# Security

## Report a problem

Please report security problems privately:
[open a security advisory](https://github.com/jrzayev/kubenpu/security/advisories/new).
Do not open a public issue for them. Tell us the version, how the agent runs and
how to repeat the problem.

## Supported versions

Only the latest release gets security fixes. Older releases are not patched, so
update to the latest one.

## Privileges of the agent

The agent reads kernel data, so it needs more than a normal pod. The container
runs as root, because the CRI socket belongs to root. It is not privileged, its
root file system is read-only, and it has no Kubernetes service account token.
The option names in the table are Helm values.

| what | why | default |
|------|-----|---------|
| `BPF` | load eBPF programs and maps | on |
| `PERFMON` | attach tracing programs and read kernel memory in them | on |
| CRI socket | find the pod and the container of a process | on |
| `/sys`, cgroups, `/dev/dri` | find devices and pods, mounted read-only | on |
| `/dev/accel` | find NPUs, mounted read-only | off, `mountAccel` |
| `SYS_ADMIN` | attach to functions of a kernel module, needed when `drm` or `vfio` is a module | off, `sysAdmin` |
| host PID namespace | find processes that opened a device before the agent started | off, `hostPID` |
| no AppArmor profile | the LSM mode reads `/sys/kernel/security/lsm`, the default profile blocks it | only with `config.lsm` |

- `SYS_ADMIN` is close to full root on the node. Turn it on only when
  `kubenpuctl check` shows that the node needs it.
- The CRI socket controls all containers of the node. The agent sends only read
  requests, but whoever controls the agent can use the socket too. A read-only
  mount does not change that.

## Metrics are not protected

`/metrics` is plain HTTP without authentication. Everyone who can reach the port
sees the names of the namespaces, pods and containers that use a device. In host
mode it shows the names of systemd units and processes.

Limit the access with a NetworkPolicy or a firewall, above all when the service
type is `NodePort` or `LoadBalancer`. The agent listens on all addresses. In host
mode, `KUBENPU_HOST=127.0.0.1` keeps it local.

## Limits of the LSM mode

With `config.lsm=enforce` the agent stops pods from opening device files. It is
an extra barrier, not a sandbox:

- It protects only while the agent runs. Before the agent starts, during a
  restart or an update, and after a crash, every pod can open the devices.
- It checks a file only when it is opened. A file that is already open stays
  usable.
- Processes outside of pods are always allowed. A privileged pod can move itself
  out of its pod cgroup, and is then allowed too.
- `config.lsm=audit` only reports, it stops nothing.
