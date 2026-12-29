#include "vmlinux.h"
#include "common.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES_VFIO_DEVICES	256
#define MAX_ENTRIES_VFIO_MAPPINGS	1024
#define MAX_ENTRIES_VFIO_INTERRUPTS	16384
#define PCI_ADDRESS_LEN	20
#define VECTOR_NAME_LEN	16

#define VFIO_IOMMU_MAP_DMA	0x3B71
#define VFIO_IOMMU_UNMAP_DMA	0x3B72
#define VFIO_DMA_MAP_FLAG_VADDR	(1 << 2)
#define VFIO_DMA_UNMAP_FLAG_VADDR	(1 << 2)
#define VFIO_IRQ_SET_DATA_NONE	(1 << 0)
#define VFIO_PCI_MSI_IRQ_INDEX	1
#define VFIO_PCI_MSIX_IRQ_INDEX	2

char LICENSE[] SEC("license") = "GPL";

struct vfio_pci_core_device {
  struct pci_dev *pdev;
} __attribute__((preserve_access_index));

struct vfio_file {
  __u64  cgroup_id;
  __u32  tgid;
  __u32  major;
  __u32  minor;
  __u32  vendor_id;
  __u32  seeded;
  __u32  _pad;
};

struct vfio_mapping {
  __u64  cgroup_id;
  __u64  mapped_bytes;
  __u32  tgid;
  __u32  vendor_id;
  __u32  seeded;
  __u32  _pad;
};

struct vfio_pci_address {
  char  name[PCI_ADDRESS_LEN];
};

struct vfio_interrupt_key {
  __u64  eventfd;
  __u64  retired_ns;
  __u32  irq;
  __u32  _pad;
};

struct vfio_interrupt_count {
  __u64  count;
  __u64  cgroup_id;
  __u64  registered_ns;
  __u64  generation;
  __u32  tgid;
  struct vfio_pci_address address;
  char  vector[VECTOR_NAME_LEN];
};

struct irq_setup {
  __u64  generation;
  __u32  active;
  struct vfio_pci_address address;
};

struct dma_map {
  __u32  argsz;
  __u32  flags;
  __u64  vaddr;
  __u64  iova;
  __u64  size;
};

struct dma_unmap {
  __u32  argsz;
  __u32  flags;
  __u64  iova;
  __u64  size;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_VFIO_DEVICES);
  __type(key, struct device_key);
  __type(value, __u32);
} vfio_groups SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_VFIO_DEVICES);
  __type(key, struct vfio_pci_address);
  __type(value, __u64);
} vfio_generations SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_VFIO_DEVICES);
  __type(key, __u64);
  __type(value, struct vfio_file);
} vfio_files SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_VFIO_MAPPINGS);
  __type(key, __u64);
  __type(value, struct vfio_mapping);
} vfio_mappings SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_VFIO_INTERRUPTS);
  __type(key, struct vfio_interrupt_key);
  __type(value, struct vfio_interrupt_count);
} vfio_interrupts SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_VFIO_INTERRUPTS);
  __type(key, __u32);
  __type(value, struct vfio_interrupt_count);
} vfio_irqs SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct irq_setup);
} irq_setups SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} vfio_dropped SEC(".maps");

static __always_inline void count_dropped(void) {
  __u32 zero = 0;
  __u64 *lost = bpf_map_lookup_elem(&vfio_dropped, &zero);
  if (lost) {
    *lost += 1;
  }
}

static __always_inline bool same_text(const char *a, const char *b, int size) {
  for (int i = 0; i < size; i++) {
    if (a[i] != b[i]) {
      return false;
    }
  }

  return true;
}

static __always_inline bool same_vector(const struct vfio_interrupt_count *a, const struct vfio_interrupt_count *b) {
  return a->cgroup_id == b->cgroup_id && a->tgid == b->tgid &&
         same_text(a->address.name, b->address.name, PCI_ADDRESS_LEN) &&
         same_text(a->vector, b->vector, VECTOR_NAME_LEN);
}

static long find_holder(struct bpf_map *map, const __u64 *key, struct vfio_file *file, struct vfio_mapping *mapping) {
  if (file->tgid != mapping->tgid) {
    return 0;
  }

  mapping->vendor_id = file->vendor_id;
  mapping->seeded = file->seeded;
  return file->seeded ? 1 : 0;
}

static __always_inline struct vfio_mapping *get_mapping(__u64 iommu) {
  struct vfio_mapping *mapping = bpf_map_lookup_elem(&vfio_mappings, &iommu);
  if (mapping) {
    return mapping;
  }

  struct vfio_mapping new = {};
  new.tgid = bpf_get_current_pid_tgid() >> 32;
  bpf_for_each_map_elem(&vfio_files, find_holder, &new, 0);
  if (!new.vendor_id) {
    return NULL;
  }
  new.cgroup_id = bpf_get_current_cgroup_id();

  bpf_map_update_elem(&vfio_mappings, &iommu, &new, BPF_NOEXIST);
  mapping = bpf_map_lookup_elem(&vfio_mappings, &iommu);
  if (!mapping) {
    count_dropped();
  }

  return mapping;
}

static __always_inline void dma_mapped(__u64 iommu, unsigned long arg) {
  struct dma_map map = {};

  struct vfio_mapping *mapping = get_mapping(iommu);
  if (!mapping) {
    return;
  }

  if (bpf_probe_read_user(&map, sizeof(map), (const void *)arg)) {
    count_dropped();
    return;
  }

  if (!(map.flags & VFIO_DMA_MAP_FLAG_VADDR)) {
    __sync_fetch_and_add(&mapping->mapped_bytes, map.size);
  }
}

static __always_inline void dma_unmapped(__u64 iommu, unsigned long arg) {
  struct dma_unmap unmap = {};

  struct vfio_mapping *mapping = bpf_map_lookup_elem(&vfio_mappings, &iommu);
  if (!mapping) {
    return;
  }

  if (bpf_probe_read_user(&unmap, sizeof(unmap), (const void *)arg)) {
    count_dropped();
    return;
  }

  if (unmap.flags & VFIO_DMA_UNMAP_FLAG_VADDR) {
    return;
  }

  __u64 mapped = mapping->mapped_bytes;
  __sync_fetch_and_sub(&mapping->mapped_bytes, unmap.size < mapped ? unmap.size : mapped);
}

SEC("fexit/vfio_group_fops_open")
int BPF_PROG(kubenpu_vfio_group_open_exit, struct inode *inode, struct file *filep, int ret) {
  if (ret) {
    return 0;
  }

  __u64 rdev = inode->i_rdev;
  struct device_key group = {.major = rdev >> 20, .minor = rdev & 0xFFFFF};

  __u32 *vendor_id = bpf_map_lookup_elem(&vfio_groups, &group);
  if (!vendor_id) {
    return 0;
  }

  __u64 key = (__u64)filep;
  struct vfio_file file = {};
  file.cgroup_id = bpf_get_current_cgroup_id();
  file.tgid = bpf_get_current_pid_tgid() >> 32;
  file.major = group.major;
  file.minor = group.minor;
  file.vendor_id = *vendor_id;

  if (bpf_map_update_elem(&vfio_files, &key, &file, BPF_ANY)) {
    count_dropped();
  }

  return 0;
}

SEC("fentry/vfio_group_fops_release")
int BPF_PROG(kubenpu_vfio_group_release, struct inode *inode, struct file *filep) {
  __u64 key = (__u64)filep;

  bpf_map_delete_elem(&vfio_files, &key);
  return 0;
}

SEC("fexit/vfio_iommu_type1_ioctl")
int BPF_PROG(kubenpu_vfio_iommu_ioctl_exit, void *iommu_data, unsigned int cmd, unsigned long arg, long ret) {
  if (ret) {
    return 0;
  }

  if (cmd == VFIO_IOMMU_MAP_DMA) {
    dma_mapped((__u64)iommu_data, arg);
  } else if (cmd == VFIO_IOMMU_UNMAP_DMA) {
    dma_unmapped((__u64)iommu_data, arg);
  }

  return 0;
}

SEC("fentry/vfio_iommu_type1_release")
int BPF_PROG(kubenpu_vfio_iommu_release, void *iommu_data) {
  __u64 key = (__u64)iommu_data;

  bpf_map_delete_elem(&vfio_mappings, &key);
  return 0;
}

SEC("fentry/vfio_pci_set_irqs_ioctl")
int BPF_PROG(kubenpu_vfio_set_irqs, struct vfio_pci_core_device *vdev, __u32 flags, unsigned int index) {
  if (index != VFIO_PCI_MSI_IRQ_INDEX && index != VFIO_PCI_MSIX_IRQ_INDEX) {
    return 0;
  }

  struct vfio_pci_address address = {};
  const char *name = vdev->pdev->dev.kobj.name;
  if (bpf_probe_read_kernel_str(address.name, sizeof(address.name), name) < 0) {
    return 0;
  }

  __u64 *generation = bpf_map_lookup_elem(&vfio_generations, &address);
  if (!generation) {
    return 0;
  }

  struct irq_setup *setup = bpf_task_storage_get(&irq_setups, bpf_get_current_task_btf(), NULL,
                                                 BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!setup) {
    count_dropped();
    return 0;
  }

  setup->address = address;
  setup->generation = *generation;
  setup->active = 1;
  return 0;
}

SEC("fexit/vfio_pci_set_irqs_ioctl")
int BPF_PROG(kubenpu_vfio_set_irqs_exit, struct vfio_pci_core_device *vdev, __u32 flags, unsigned int index,
             unsigned int start, unsigned int count, void *data, int ret) {
  struct irq_setup *setup = bpf_task_storage_get(&irq_setups, bpf_get_current_task_btf(), NULL, 0);
  if (!setup || !setup->active) {
    return 0;
  }
  setup->active = 0;

  if (ret || count || !(flags & VFIO_IRQ_SET_DATA_NONE)) {
    return 0;
  }

  __u64 *generation = bpf_map_lookup_elem(&vfio_generations, &setup->address);
  if (generation) {
    __sync_fetch_and_add(generation, 1);
  }

  return 0;
}

SEC("fentry/request_threaded_irq")
int BPF_PROG(kubenpu_request_threaded_irq, unsigned int irq, void *handler, void *thread_fn, unsigned long flags,
             const char *name, void *eventfd) {
  struct irq_setup *setup = bpf_task_storage_get(&irq_setups, bpf_get_current_task_btf(), NULL, 0);
  if (!setup || !setup->active) {
    return 0;
  }

  struct vfio_interrupt_key key = {.eventfd = (__u64)eventfd, .irq = irq};
  struct vfio_interrupt_count new = {};
  new.cgroup_id = bpf_get_current_cgroup_id();
  new.registered_ns = bpf_ktime_get_ns();
  new.generation = setup->generation;
  new.tgid = bpf_get_current_pid_tgid() >> 32;
  new.address = setup->address;
  bpf_probe_read_kernel_str(new.vector, sizeof(new.vector), name);

  struct vfio_interrupt_count *old = bpf_map_lookup_elem(&vfio_interrupts, &key);
  if (old) {
    if (same_vector(old, &new)) {
      old->generation = new.generation;
      return 0;
    }

    key.retired_ns = new.registered_ns;
    if (bpf_map_update_elem(&vfio_interrupts, &key, old, BPF_NOEXIST)) {
      count_dropped();
    }
    key.retired_ns = 0;
  }

  if (bpf_map_update_elem(&vfio_interrupts, &key, &new, BPF_ANY)) {
    count_dropped();
  }

  return 0;
}

static __always_inline struct vfio_interrupt_count *active_interrupts(struct vfio_interrupt_count *interrupts) {
  if (!interrupts) {
    return NULL;
  }

  __u64 *generation = bpf_map_lookup_elem(&vfio_generations, &interrupts->address);
  if (!generation || *generation != interrupts->generation) {
    return NULL;
  }

  return interrupts;
}

SEC("fentry/vfio_msihandler")
int BPF_PROG(kubenpu_vfio_msihandler, int irq, void *arg) {
  struct vfio_interrupt_key key = {.eventfd = (__u64)arg, .irq = irq};

  struct vfio_interrupt_count *interrupts = active_interrupts(bpf_map_lookup_elem(&vfio_interrupts, &key));
  if (!interrupts) {
    interrupts = active_interrupts(bpf_map_lookup_elem(&vfio_irqs, &key.irq));
  }
  if (interrupts) {
    __sync_fetch_and_add(&interrupts->count, 1);
  }

  return 0;
}
