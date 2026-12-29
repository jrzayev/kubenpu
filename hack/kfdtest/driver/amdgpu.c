#include <linux/delay.h>
#include <linux/device_cgroup.h>
#include <linux/fs.h>
#include <linux/kfd_ioctl.h>
#include <linux/kobject.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/platform_device.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <drm/amdgpu_drm.h>
#include <drm/drm_device.h>
#include <drm/drm_drv.h>
#include <drm/drm_file.h>
#include <drm/drm_gem.h>
#include <drm/drm_ioctl.h>

#define STUB_MODEL	"kubenpu-stub"
#define STUB_MAX_NODES	16
#define STUB_MAX_PARTITIONS	8
#define STUB_MAX_ARGUMENT	128
#define STUB_MAX_SLEEP_MS	10000
#define STUB_COMPUTE_UNITS	304
#define STUB_SIMDS_PER_UNIT	4
#define STUB_MEMORY_BYTES	(1ULL << 30)
#define STUB_FIRST_GPU_ID	50001
#define STUB_IOC_CREATE_PROCESS	0x27
#define STUB_IOC_END	0x28

enum {
	STUB_OCCUPANCY_MISSING,
	STUB_OCCUPANCY_WORKS,
	STUB_OCCUPANCY_FAILS,
};

static unsigned int partitions = 1;
module_param(partitions, uint, 0444);
MODULE_PARM_DESC(partitions, "partitions of a GPU, between 1 and 8");

static unsigned int occupancy = STUB_OCCUPANCY_WORKS;
module_param(occupancy, uint, 0444);
MODULE_PARM_DESC(occupancy, "cu_occupancy: 0 is missing, 1 works, 2 returns an error");

struct stub_node {
	struct kobject *kobj;
	struct kobj_attribute gpu_id_attr;
	struct kobj_attribute name_attr;
	struct kobj_attribute properties_attr;
	struct pci_dev *pdev;
	struct platform_device *partition;
	struct drm_device *drm;
	u32 gpu_id;
	u32 location;
	u32 units;
};

struct stub_usage {
	struct kobject *stats;
	struct kobj_attribute memory_attr;
	struct kobj_attribute units_attr;
	char memory_name[32];
	atomic64_t memory;
	atomic_t units;
};

struct stub_object {
	struct list_head list;
	struct stub_usage *usage;
	u64 id;
	u64 memory;
	u32 units;
};

struct stub_context {
	struct list_head list;
	struct list_head objects;
	struct work_struct release;
	struct kref ref;
	struct kobject *kobj;
	struct stub_context *primary;
	struct task_struct *lead;
	struct stub_usage usage[STUB_MAX_NODES];
	int next_context;
};

static struct class kfd_class = {
	.name = "kfd",
};

static int kfd_major;
static struct device *kfd_device;
static struct kobject *stub_proc;
static struct kobject *stub_topology;
static struct kobject *stub_nodes_kobj;
static struct stub_node *stub_nodes[STUB_MAX_NODES];
static struct workqueue_struct *stub_queue;
static atomic_t stub_partition_number;
static u64 stub_next_id = 1;
static LIST_HEAD(stub_contexts);
static DEFINE_MUTEX(stub_lock);

static bool stub_may_read(struct stub_node *node)
{
	if (!node->gpu_id)
		return true;

	return !devcgroup_check_permission(DEVCG_DEV_CHAR, DRM_MAJOR, node->drm->render->index,
					   DEVCG_ACC_WRITE | DEVCG_ACC_READ);
}

static ssize_t stub_show_gpu_id(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct stub_node *node = container_of(attr, struct stub_node, gpu_id_attr);

	return stub_may_read(node) ? sysfs_emit(buf, "%u\n", node->gpu_id) : -EPERM;
}

static ssize_t stub_show_name(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct stub_node *node = container_of(attr, struct stub_node, name_attr);

	if (!stub_may_read(node))
		return -EPERM;

	return sysfs_emit(buf, "%s\n", node->gpu_id ? STUB_MODEL : "");
}

static ssize_t stub_show_properties(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct stub_node *node = container_of(attr, struct stub_node, properties_attr);

	if (!stub_may_read(node))
		return -EPERM;

	return sysfs_emit(buf,
			  "cpu_cores_count %u\nsimd_count %u\nsimd_per_cu %u\nvendor_id %u\nlocation_id %u\ndomain %u\ndrm_render_minor %d\n",
			  node->gpu_id ? 0 : 1, node->units * STUB_SIMDS_PER_UNIT,
			  node->gpu_id ? STUB_SIMDS_PER_UNIT : 0, node->gpu_id ? node->pdev->vendor : 0,
			  node->location, node->gpu_id ? pci_domain_nr(node->pdev->bus) : 0,
			  node->gpu_id ? node->drm->render->index : 0);
}

static ssize_t stub_show_memory(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct stub_usage *usage = container_of(attr, struct stub_usage, memory_attr);

	return sysfs_emit(buf, "%llu\n", (u64)atomic64_read(&usage->memory));
}

static ssize_t stub_show_units(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct stub_usage *usage = container_of(attr, struct stub_usage, units_attr);

	if (occupancy == STUB_OCCUPANCY_FAILS)
		return -EINVAL;

	return sysfs_emit(buf, "%d\n", atomic_read(&usage->units));
}

static int stub_add_file(struct kobject *kobj, struct kobj_attribute *attr, const char *name,
			 ssize_t (*show)(struct kobject *kobj, struct kobj_attribute *attr, char *buf))
{
	sysfs_attr_init(&attr->attr);
	attr->attr.name = name;
	attr->attr.mode = 0444;
	attr->show = show;

	return sysfs_create_file(kobj, &attr->attr);
}

static int stub_add_usage(struct stub_context *context, int i)
{
	struct stub_usage *usage = &context->usage[i];
	char name[32];
	int ret;

	snprintf(usage->memory_name, sizeof(usage->memory_name), "vram_%u", stub_nodes[i]->gpu_id);
	ret = stub_add_file(context->kobj, &usage->memory_attr, usage->memory_name, stub_show_memory);
	if (ret)
		return ret;

	snprintf(name, sizeof(name), "stats_%u", stub_nodes[i]->gpu_id);
	usage->stats = kobject_create_and_add(name, context->kobj);
	if (!usage->stats)
		return -ENOMEM;

	if (occupancy == STUB_OCCUPANCY_MISSING)
		return 0;

	return stub_add_file(usage->stats, &usage->units_attr, "cu_occupancy", stub_show_units);
}

static void stub_free_object(struct stub_object *object)
{
	atomic64_sub(object->memory, &object->usage->memory);
	atomic_sub(object->units, &object->usage->units);
	list_del(&object->list);
	kfree(object);
}

static void stub_put_context(struct stub_context *context);

static void stub_release_work(struct work_struct *work)
{
	struct stub_context *context = container_of(work, struct stub_context, release);
	struct stub_context *primary = context->primary;
	struct stub_object *object, *next;
	int i;

	mutex_lock(&stub_lock);
	list_for_each_entry_safe(object, next, &context->objects, list)
		stub_free_object(object);
	mutex_unlock(&stub_lock);

	for (i = 0; i < STUB_MAX_NODES; i++) {
		if (!context->usage[i].stats)
			continue;

		sysfs_remove_file(context->kobj, &context->usage[i].memory_attr.attr);
		if (occupancy != STUB_OCCUPANCY_MISSING)
			sysfs_remove_file(context->usage[i].stats, &context->usage[i].units_attr.attr);
		kobject_put(context->usage[i].stats);
	}
	kobject_put(context->kobj);

	mutex_lock(&stub_lock);
	list_del(&context->list);
	mutex_unlock(&stub_lock);
	put_task_struct(context->lead);
	kfree(context);

	if (primary)
		stub_put_context(primary);
}

static void stub_release_context(struct kref *ref)
{
	struct stub_context *context = container_of(ref, struct stub_context, ref);

	INIT_WORK(&context->release, stub_release_work);
	queue_work(stub_queue, &context->release);
}

static void stub_put_context(struct stub_context *context)
{
	mutex_lock(&stub_lock);
	kref_put(&context->ref, stub_release_context);
	mutex_unlock(&stub_lock);
}

static struct stub_context *stub_create_context(struct stub_context *primary)
{
	struct stub_context *context = kzalloc(sizeof(*context), GFP_KERNEL);
	char name[32];
	int i, ret = 0;

	if (!context)
		return ERR_PTR(-ENOMEM);

	kref_init(&context->ref);
	list_add(&context->list, &stub_contexts);
	INIT_LIST_HEAD(&context->objects);
	context->lead = get_task_struct(current->group_leader);
	context->primary = primary;
	if (primary)
		snprintf(name, sizeof(name), "context_%d", ++primary->next_context);
	else
		snprintf(name, sizeof(name), "%d", context->lead->pid);

	context->kobj = kobject_create_and_add(name, primary ? primary->kobj : stub_proc);
	if (!context->kobj)
		ret = -ENOMEM;
	for (i = 0; !ret && i < STUB_MAX_NODES; i++) {
		if (stub_nodes[i] && stub_nodes[i]->gpu_id)
			ret = stub_add_usage(context, i);
	}
	if (primary)
		kref_get(&primary->ref);
	if (!ret)
		return context;

	kref_put(&context->ref, stub_release_context);
	return ERR_PTR(ret);
}

static struct stub_context *stub_find_context(void)
{
	struct stub_context *context;

	list_for_each_entry(context, &stub_contexts, list) {
		if (!context->primary && context->lead == current->group_leader)
			return context;
	}

	return NULL;
}

static int kfd_open(struct inode *inode, struct file *filep)
{
	struct stub_context *context;

	mutex_lock(&stub_lock);
	while ((context = stub_find_context()) && !kref_get_unless_zero(&context->ref)) {
		mutex_unlock(&stub_lock);
		flush_workqueue(stub_queue);
		mutex_lock(&stub_lock);
	}
	if (!context)
		context = stub_create_context(NULL);
	mutex_unlock(&stub_lock);
	if (IS_ERR(context))
		return PTR_ERR(context);

	filep->private_data = context;
	return nonseekable_open(inode, filep);
}

static int kfd_release(struct inode *inode, struct file *filep)
{
	stub_put_context(filep->private_data);
	return 0;
}

static struct stub_usage *stub_find_usage(struct stub_context *context, u32 gpu_id)
{
	int i;

	for (i = 0; i < STUB_MAX_NODES; i++) {
		if (gpu_id && stub_nodes[i] && stub_nodes[i]->gpu_id == gpu_id)
			return &context->usage[i];
	}

	return NULL;
}

static struct stub_object *stub_add_object(struct stub_context *context, u32 gpu_id, u64 memory, u32 units)
{
	struct stub_usage *usage = stub_find_usage(context, gpu_id);
	struct stub_object *object;

	if (!usage)
		return ERR_PTR(-EINVAL);
	if (atomic64_read(&usage->memory) + memory > STUB_MEMORY_BYTES)
		return ERR_PTR(-ENOMEM);

	object = kzalloc(sizeof(*object), GFP_KERNEL);
	if (!object)
		return ERR_PTR(-ENOMEM);

	object->usage = usage;
	object->id = stub_next_id++;
	object->memory = memory;
	object->units = units;
	atomic64_add(memory, &usage->memory);
	atomic_add(units, &usage->units);
	list_add(&object->list, &context->objects);
	return object;
}

static int stub_remove_object(struct stub_context *context, u64 id)
{
	struct stub_object *object;

	list_for_each_entry(object, &context->objects, list) {
		if (object->id == id) {
			stub_free_object(object);
			return 0;
		}
	}

	return -EINVAL;
}

static int stub_alloc_memory(struct stub_context *context, struct kfd_ioctl_alloc_memory_of_gpu_args *args)
{
	struct stub_object *object;
	u64 size = args->size;

	if (!size || !(args->flags & (KFD_IOC_ALLOC_MEM_FLAGS_VRAM | KFD_IOC_ALLOC_MEM_FLAGS_GTT)))
		return -EINVAL;
	if (args->flags & KFD_IOC_ALLOC_MEM_FLAGS_AQL_QUEUE_MEM)
		size >>= 1;

	object = stub_add_object(context, args->gpu_id,
				 args->flags & KFD_IOC_ALLOC_MEM_FLAGS_VRAM ? PAGE_ALIGN(size) : 0, 0);
	if (IS_ERR(object))
		return PTR_ERR(object);

	args->handle = object->id;
	return 0;
}

static int stub_create_queue(struct stub_context *context, struct kfd_ioctl_create_queue_args *args)
{
	struct stub_object *object;

	if (args->queue_percentage > KFD_MAX_QUEUE_PERCENTAGE)
		return -EINVAL;

	object = stub_add_object(context, args->gpu_id, 0,
				 STUB_COMPUTE_UNITS / partitions * args->queue_percentage / KFD_MAX_QUEUE_PERCENTAGE);
	if (IS_ERR(object))
		return PTR_ERR(object);

	args->queue_id = object->id;
	return 0;
}

static int stub_create_process(struct file *filep, struct stub_context *primary)
{
	struct stub_context *context;

	if (primary->primary)
		return -EINVAL;

	context = stub_create_context(primary);
	if (IS_ERR(context))
		return PTR_ERR(context);

	filep->private_data = context;
	kref_put(&primary->ref, stub_release_context);
	return 0;
}

static int stub_wait_events(struct kfd_ioctl_wait_events_args *args)
{
	if (msleep_interruptible(min_t(u32, args->timeout, STUB_MAX_SLEEP_MS)))
		return -ERESTARTSYS;

	args->wait_result = KFD_IOC_WAIT_RESULT_TIMEOUT;
	return 0;
}

static int stub_call(struct file *filep, unsigned int nr, void *data)
{
	struct stub_context *context = filep->private_data;
	int ret;

	if (nr == _IOC_NR(AMDKFD_IOC_WAIT_EVENTS))
		return stub_wait_events(data);

	mutex_lock(&stub_lock);
	switch (nr) {
	case _IOC_NR(AMDKFD_IOC_GET_VERSION):
		((struct kfd_ioctl_get_version_args *)data)->major_version = KFD_IOCTL_MAJOR_VERSION;
		((struct kfd_ioctl_get_version_args *)data)->minor_version = KFD_IOCTL_MINOR_VERSION;
		ret = 0;
		break;
	case _IOC_NR(AMDKFD_IOC_CREATE_QUEUE):
		ret = stub_create_queue(context, data);
		break;
	case _IOC_NR(AMDKFD_IOC_DESTROY_QUEUE):
		ret = stub_remove_object(context, ((struct kfd_ioctl_destroy_queue_args *)data)->queue_id);
		break;
	case _IOC_NR(AMDKFD_IOC_ALLOC_MEMORY_OF_GPU):
		ret = stub_alloc_memory(context, data);
		break;
	case _IOC_NR(AMDKFD_IOC_FREE_MEMORY_OF_GPU):
		ret = stub_remove_object(context, ((struct kfd_ioctl_free_memory_of_gpu_args *)data)->handle);
		break;
	case STUB_IOC_CREATE_PROCESS:
		ret = stub_create_process(filep, context);
		break;
	default:
		ret = 0;
	}
	mutex_unlock(&stub_lock);

	return ret;
}

static noinline long kfd_ioctl(struct file *filep, unsigned int cmd, unsigned long arg)
{
	struct stub_context *context = filep->private_data;
	unsigned int nr = _IOC_NR(cmd);
	unsigned int size = _IOC_SIZE(cmd);
	u64 data[STUB_MAX_ARGUMENT / sizeof(u64)] = {};
	int ret;

	if (!nr || nr >= STUB_IOC_END || size > sizeof(data))
		return -ENOTTY;
	if (context->lead != current->group_leader)
		return -EBADF;
	if (_IOC_DIR(cmd) & _IOC_WRITE && copy_from_user(data, (void __user *)arg, size))
		return -EFAULT;

	ret = stub_call(filep, nr, data);
	if (_IOC_DIR(cmd) & _IOC_READ && copy_to_user((void __user *)arg, data, size))
		return -EFAULT;

	return ret;
}

static const struct file_operations kfd_fops = {
	.owner = THIS_MODULE,
	.open = kfd_open,
	.release = kfd_release,
	.unlocked_ioctl = kfd_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static int stub_drm_ioctl(struct drm_device *dev, void *data, struct drm_file *file)
{
	return 0;
}

static const struct drm_ioctl_desc stub_drm_ioctls[] = {
	DRM_IOCTL_DEF_DRV(AMDGPU_GEM_CREATE, stub_drm_ioctl, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(AMDGPU_CS, stub_drm_ioctl, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(AMDGPU_WAIT_CS, stub_drm_ioctl, DRM_RENDER_ALLOW),
};

DEFINE_DRM_GEM_FOPS(stub_drm_fops);

static const struct drm_driver stub_drm_driver = {
	.driver_features = DRIVER_GEM | DRIVER_RENDER,
	.fops = &stub_drm_fops,
	.ioctls = stub_drm_ioctls,
	.num_ioctls = ARRAY_SIZE(stub_drm_ioctls),
	.name = "amdgpu",
	.desc = STUB_MODEL,
	.major = 3,
};

static void stub_remove_node(int i)
{
	struct stub_node *node = stub_nodes[i];

	if (!node)
		return;

	kobject_put(node->kobj);
	if (node->drm) {
		drm_dev_unregister(node->drm);
		drm_dev_put(node->drm);
	}
	platform_device_unregister(node->partition);

	mutex_lock(&stub_lock);
	stub_nodes[i] = NULL;
	mutex_unlock(&stub_lock);
	kfree(node);
}

static int stub_add_drm(struct stub_node *node, struct device *parent)
{
	struct drm_device *drm = drm_dev_alloc(&stub_drm_driver, parent);
	int ret;

	if (IS_ERR(drm))
		return PTR_ERR(drm);

	ret = drm_dev_register(drm, 0);
	if (ret) {
		drm_dev_put(drm);
		return ret;
	}

	node->drm = drm;
	return 0;
}

static int stub_add_partition(struct stub_node *node)
{
	char name[32];

	snprintf(name, sizeof(name), "amdgpu_xcp_%d", atomic_fetch_inc(&stub_partition_number));
	node->partition = platform_device_register_simple(name, PLATFORM_DEVID_NONE, NULL, 0);
	if (IS_ERR(node->partition)) {
		int ret = PTR_ERR(node->partition);

		node->partition = NULL;
		return ret;
	}

	return stub_add_drm(node, &node->partition->dev);
}

static int stub_add_node(int i, struct pci_dev *pdev, unsigned int partition)
{
	struct stub_node *node = kzalloc(sizeof(*node), GFP_KERNEL);
	char name[16];
	int ret = 0;

	if (!node)
		return -ENOMEM;

	stub_nodes[i] = node;
	if (pdev) {
		node->pdev = pdev;
		node->gpu_id = STUB_FIRST_GPU_ID + i;
		node->location = pci_dev_id(pdev) | partition;
		node->units = STUB_COMPUTE_UNITS / partitions;
		ret = partition ? stub_add_partition(node) : stub_add_drm(node, &pdev->dev);
	}
	if (ret)
		goto remove;

	snprintf(name, sizeof(name), "%d", i);
	node->kobj = kobject_create_and_add(name, stub_nodes_kobj);
	ret = node->kobj ? 0 : -ENOMEM;
	if (!ret)
		ret = stub_add_file(node->kobj, &node->gpu_id_attr, "gpu_id", stub_show_gpu_id);
	if (!ret)
		ret = stub_add_file(node->kobj, &node->name_attr, "name", stub_show_name);
	if (!ret)
		ret = stub_add_file(node->kobj, &node->properties_attr, "properties", stub_show_properties);
	if (!ret)
		return 0;

remove:
	stub_remove_node(i);
	return ret;
}

static void stub_remove(struct pci_dev *pdev)
{
	int i;

	for (i = STUB_MAX_NODES - 1; i >= 0; i--) {
		if (stub_nodes[i] && stub_nodes[i]->pdev == pdev)
			stub_remove_node(i);
	}
}

static int stub_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	unsigned int partition;
	int i = 0, ret;

	for (partition = 0; partition < partitions; partition++) {
		while (i < STUB_MAX_NODES && stub_nodes[i])
			i++;

		ret = i < STUB_MAX_NODES ? stub_add_node(i, pdev, partition) : -ENOSPC;
		if (ret) {
			stub_remove(pdev);
			return ret;
		}
	}

	return 0;
}

static const struct pci_device_id stub_ids[] = {
	{ PCI_DEVICE(0x1234, 0x11e8) },
	{ }
};
MODULE_DEVICE_TABLE(pci, stub_ids);

static struct pci_driver stub_driver = {
	.name = "amdgpu",
	.id_table = stub_ids,
	.probe = stub_probe,
	.remove = stub_remove,
};

static void stub_remove_device(void)
{
	stub_remove_node(0);
	kobject_put(stub_nodes_kobj);
	kobject_put(stub_topology);
	kobject_put(stub_proc);
	device_destroy(&kfd_class, MKDEV(kfd_major, 0));
	class_unregister(&kfd_class);
	unregister_chrdev(kfd_major, "kfd");
	destroy_workqueue(stub_queue);
}

static int stub_add_device(void)
{
	int ret;

	stub_queue = alloc_workqueue("kfd_process_wq", WQ_UNBOUND, 0);
	if (!stub_queue)
		return -ENOMEM;

	kfd_major = register_chrdev(0, "kfd", &kfd_fops);
	if (kfd_major < 0) {
		destroy_workqueue(stub_queue);
		return kfd_major;
	}

	ret = class_register(&kfd_class);
	if (ret)
		goto unregister;

	kfd_device = device_create(&kfd_class, NULL, MKDEV(kfd_major, 0), NULL, "kfd");
	if (IS_ERR(kfd_device)) {
		ret = PTR_ERR(kfd_device);
		goto remove_class;
	}

	stub_proc = kobject_create_and_add("proc", &kfd_device->kobj);
	stub_topology = kobject_create_and_add("topology", &kfd_device->kobj);
	if (stub_topology)
		stub_nodes_kobj = kobject_create_and_add("nodes", stub_topology);
	ret = stub_proc && stub_nodes_kobj ? stub_add_node(0, NULL, 0) : -ENOMEM;
	if (ret)
		stub_remove_device();

	return ret;

remove_class:
	class_unregister(&kfd_class);
unregister:
	unregister_chrdev(kfd_major, "kfd");
	destroy_workqueue(stub_queue);
	return ret;
}

static int __init stub_init(void)
{
	int ret;

	if (!partitions || partitions > STUB_MAX_PARTITIONS || occupancy > STUB_OCCUPANCY_FAILS)
		return -EINVAL;

	ret = stub_add_device();
	if (ret)
		return ret;

	ret = pci_register_driver(&stub_driver);
	if (ret)
		stub_remove_device();

	return ret;
}

static void __exit stub_exit(void)
{
	flush_workqueue(stub_queue);
	pci_unregister_driver(&stub_driver);
	stub_remove_device();
}

module_init(stub_init);
module_exit(stub_exit);
MODULE_DESCRIPTION("Stub of amdgpu.ko for kubenpu tests");
MODULE_LICENSE("GPL");
