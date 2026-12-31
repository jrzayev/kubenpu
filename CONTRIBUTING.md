# Contributing

## Build

You need Go, the version is in `go.mod`. The programs run on Linux x86-64 with
kernel 6.1 or newer, but you can build them on any system.

```shell
make build
```

This creates `bin/agent` and `bin/kubenpuctl`.

## Checks without a device

Run these on Linux x86-64. CI runs the same checks.

```shell
go test -race ./...
make vet
golangci-lint run
make check-manifests
```

- Without root, the unit tests skip the parts that load BPF maps and programs.
  Run them as root too when you change something there.
- The linter is golangci-lint. CI uses the version in
  `hack/golangci-lint/Dockerfile`, because Dependabot can update it there. On
  another system set `GOOS=linux GOARCH=amd64` for the linter.
- `make check-manifests` needs Helm. It renders the Helm, Kustomize and Tanka
  manifests and downloads the tools that it needs.

## VM tests

The programs in `hack/` test the agent without a real accelerator. They load
kernel modules and take over PCI devices, so use an x86-64 VM that you can throw
away.

```shell
make build
GOOS=linux GOARCH=amd64 go build -o bin/ ./hack/vfiotest ./hack/nvidiatest ./hack/kfdtest
```

Give the VM an IOMMU and two test devices of QEMU: `edu` has one MSI vector,
`igb` has several MSI-X vectors. Add these options to your QEMU command, and
`intel_iommu=on` to the kernel command line of the VM:

```
-machine q35,kernel-irqchip=split -device intel-iommu,intremap=on -device edu,addr=4 -device igb,addr=5
```

Copy the repository into the VM and run the tests there as root, in the
repository folder. All programs start the agent, use the device, compare the
metrics and fail when a number is wrong.

VFIO:

```shell
modprobe vfio-pci
for device in 0000:00:04.0 0000:00:05.0; do
  path=/sys/bus/pci/devices/$device
  echo vfio-pci > "$path/driver_override"
  [ ! -e "$path/driver" ] || echo "$device" > "$path/driver/unbind"
  echo "$device" > /sys/bus/pci/drivers_probe
  bin/vfiotest -device "$device" -agent bin/agent
done
```

NVIDIA, with stub modules instead of the real driver. This needs the headers of
the running kernel:

```shell
make -C hack/nvidiatest/driver
bin/nvidiatest -modules hack/nvidiatest/driver -agent bin/agent
```

AMD compute (`/dev/kfd`), also with a stub module. It uses every `edu` device as
a GPU, so take the device back from VFIO first:

```shell
path=/sys/bus/pci/devices/0000:00:04.0
echo > "$path/driver_override"
[ ! -e "$path/driver" ] || echo 0000:00:04.0 > "$path/driver/unbind"

modprobe drm
make -C hack/kfdtest/driver
bin/kfdtest -modules hack/kfdtest/driver -agent bin/agent
rmmod amdgpu
bin/kfdtest -modules hack/kfdtest/driver -agent bin/agent -partitions 4
```

Add a second `-device edu` to test two GPUs. Add `-device ati-vga` to test a
driver that is loaded after the agent.

### DRM and LSM

These need a cluster node with a supported device at `/dev/dri/renderD128` and
`bpf` in `/sys/kernel/security/lsm`.

Build both images and load them into the container runtime of the node:

```shell
docker build --platform linux/amd64 -t kubenpu:dev .
docker build --platform linux/amd64 -f hack/ioctlstorm/Dockerfile -t ioctlstorm:dev .
```

Then install the agent with access control and start one pod that is allowed to
open the device and one that is not:

```shell
helm install kubenpu deploy/helm -n kubenpu --create-namespace --wait \
  --set image.repository=kubenpu --set image.tag=dev \
  --set config.lsm=enforce --set config.lsmAllowNamespaces=lsm-allowed
hack/lsmtest/test.sh
```

The script checks that the pod in `lsm-allowed` ends as `Succeeded` and the pod
in `lsm-denied` as `Failed` with `operation not permitted`. With the `i915`
driver, the calls of the allowed pod are in `kubenpu_ioctl_total` with
`kind="wait"`.

## BPF code

The programs are in `bpf/`. After a change, generate the Go code and the object
files again. This needs `clang` and `llvm-strip`.

```shell
make generate
```

Commit the `.go` and `.o` files of the program that you changed. Another version
of clang can also change the other `.o` files, leave those out.

`bpf/vmlinux.h` works on every kernel with BTF, because the programs find the offsets
of fields when they are loaded. To make it from your own kernel:

```shell
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
```

## New hardware

A driver that goes through `drm_ioctl` needs only a new package:

1. Copy `pkg/hw/xe/` and change the names, `Match` and the tests.
2. Take the ioctl numbers from the uapi header of the kernel. `Ioctls` says which
   ones are `submit`, `alloc` and `wait`. `AllocSizeOffsets` is the byte offset of
   the 64-bit size in the struct of each `alloc`.
3. Import the package in `cmd/agent/main.go` and `cmd/kubenpuctl/devices.go`, and
   add the driver to `cmd/agent/vendors_test.go` and
   `cmd/kubenpuctl/devices_test.go`.
4. Run a real workload and look for calls that are not mapped:

```shell
sudo bin/kubenpuctl check
sudo bin/kubenpuctl trace --all --duration 30s
```

Other drivers need their own BPF program. Please open an issue first.

If you only want to report that a device works or not, use the
[hardware report](https://github.com/jrzayev/kubenpu/issues/new?template=hardware-report.yml).

## Pull requests

- One topic per pull request, with a test for each change of behavior.
- The checks above pass.
- A new option works in Helm, Kustomize and Tanka, and `hack/manifests/check.sh`
  covers it. It is in `docs/installation.md`, a new metric is in `docs/metrics.md`.
- Say on which kernel and hardware you tested it. Call hardware tested only after
  a run on the real device.
- No secrets, host names or serial numbers in code, logs and screenshots.
