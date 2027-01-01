# Access control

The agent can decide which namespaces may open a GPU, NPU or TPU. It is off by
default.

A BPF LSM program runs when a file is opened. If the file is a device that the agent
knows and the namespace of the pod may not use it, `open` fails with
`operation not permitted`. This also stops privileged pods.

- [Requirements](#requirements)
- [Modes and lists](#modes-and-lists)
- [Turn it on](#turn-it-on)
- [Example](#example)
- [What was tested](#what-was-tested)
- [Limits](#limits)

## Requirements

- `bpf` is an active LSM of the kernel.
- Kubernetes. It does not work in [host mode](host-mode.md).
- The agent container runs without an AppArmor profile, because the default profile
  hides `/sys/kernel/security/lsm`. The Helm chart does this itself.

`kubenpuctl check` shows if `bpf` is active. When it is not, it prints the active list:

```
bpf lsm         warn    bpf is not an active LSM, add bpf to the lsm= boot parameter: active LSMs "lockdown,capability,landlock,yama,apparmor"
```

Then add `bpf` to this list in the kernel command line, here
`lsm=lockdown,capability,landlock,yama,apparmor,bpf`, and start the machine again.

## Modes and lists

| `config.lsm` | a forbidden open | counted and logged |
|--------------|------------------|--------------------|
| `off` | works | no |
| `audit` | works | yes |
| `enforce` | fails | yes |

Set exactly one list. With both or none the agent stops with an error.

| list | namespace is in the list | other namespaces | pod that the agent does not know yet |
|------|--------------------------|------------------|--------------------------------------|
| `config.lsmAllowNamespaces` | may open | forbidden | forbidden |
| `config.lsmDenyNamespaces` | forbidden | may open | may open |

Processes outside of pods are always allowed. With an allow list add the namespaces
of device plugins and monitoring too, if their pods open the device.

## Turn it on

Start with `audit` and look who would be stopped:

```bash
helm upgrade --install kubenpu oci://ghcr.io/jrzayev/charts/kubenpu \
  -n kubenpu --create-namespace \
  --set config.lsm=audit --set 'config.lsmAllowNamespaces=llm\,video'
```

```promql
sum by (namespace, pod, device) (increase(kubenpu_access_denied_total[1d]))
```

When only the right pods are left, set `config.lsm=enforce`.

## Example

NVIDIA L4, `config.lsm=enforce`, `config.lsmAllowNamespaces=hwtest-allowed`. A pod in
each namespace opened the three device files:

```
hwtest-denied: /dev/nvidia-uvm=EPERM /dev/nvidia0=EPERM /dev/nvidiactl=EPERM
hwtest-allowed: /dev/nvidia-uvm=opened /dev/nvidia0=opened /dev/nvidiactl=opened
```

The log of the agent:

```
lsm: access control attached: mode=enforce allow=hwtest-allowed devices=5
lsm: denied open of device nvidia-uvm (nvidia) by hwtest-denied/open-device/worker: tgid=2868 known=true mode=enforce
```

![Denied opens on the Overview dashboard](images/access-control.png)

The pod `open-device` tried again and again: 24 denied opens, 8 for each device file.
The pod in the allowed namespace is not in the table.

## What was tested

In mode `enforce` with an allow list. On these devices the open failed in the forbidden
namespace and worked in the allowed one:

| device | device files |
|--------|--------------|
| NVIDIA L4 | `/dev/nvidia0`, `/dev/nvidiactl`, `/dev/nvidia-uvm` |
| AMD MI325X | `/dev/kfd` and the render nodes in `/dev/dri` |
| Google TPU v5e | `/dev/vfio/0` |
| Intel Arrow Lake iGPU | its files in `/dev/dri` |
| Qualcomm Cloud AI 100, 8 cards | all 8 files `/dev/accel/accel*` |

On an Intel Arrow Lake NPU we have only the result of the forbidden namespace: the open
was denied.

## Limits

It is an extra barrier, not a sandbox:

- It protects only while the agent runs. Before the agent starts, during a restart
  or an update, and after a crash, every pod can open the devices.
- A file that is already open stays usable. Restart the pods after you change the
  list.
- After a reload of the NVIDIA or AMD driver new device files are not protected for up
  to 0.5 seconds.
- Other new devices are not protected until the agent is restarted. The log names
  them.
- A device without support in KubeNPU is not protected. The log names it:
  `lsm: no access control for card0`.
- A privileged pod can move itself out of its pod cgroup, and is then allowed.
- The agent can follow 4096 pods on a node.
