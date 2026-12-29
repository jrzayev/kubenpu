#include <linux/cdev.h>
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#define RM_MAJOR	195
#define RM_CONTROL_MINOR	255
#define RM_MINORS	256
#define RM_MAX_GPUS	8
#define RM_MAX_ARGUMENT	16384
#define RM_MAX_SLEEP_MS	10000
#define RM_MEMORY_BYTES	(1ULL << 30)
#define RM_MEMORY_ALIGN	(64ULL << 10)
#define RM_FIRST_HANDLE	0xC1D00000
#define RM_NO_HANDLE	0xFFFFFFFF

#define RM_ESC_ALLOC_OBJECT	0x28
#define RM_ESC_FREE	0x29
#define RM_ESC_CONTROL	0x2A
#define RM_ESC_ALLOC	0x2B
#define RM_ESC_DUP	0x34
#define RM_ESC_HEAP	0x4A
#define RM_ESC_CARD_INFO	200
#define RM_ESC_REGISTER_FD	201
#define RM_ESC_VERSION	210
#define RM_ESC_XFER	211

#define RM_CLASS_ROOT	0x0
#define RM_CLASS_ROOT_NON_PRIV	0x1
#define RM_CLASS_MEMORY	0x40
#define RM_CLASS_ROOT_CLIENT	0x41
#define RM_CLASS_DEVICE	0x80
#define RM_CLASS_SUBDEVICE	0x2080

#define RM_HEAP_ALLOC_SIZE	2
#define RM_HEAP_FREE	3
#define RM_HEAP_ALLOC_TILED	6
#define RM_HEAP_ALLOC_RANGE	14
#define RM_HEAP_VIRTUAL	(1 << 19)

#define RM_CONTROL_SLEEP	0x5354

#define RM_OK	0x00
#define RM_DUPLICATE_NAME	0x19
#define RM_INVALID_ARGUMENT	0x1F
#define RM_INVALID_CLIENT	0x23
#define RM_INVALID_HANDLE	0x33
#define RM_INVALID_PARENT	0x36
#define RM_NO_MEMORY	0x51
#define RM_OBJECT_NOT_FOUND	0x57

struct rm_xfer {
	u32 nr;
	u32 size;
	u64 argument;
};

struct rm_alloc {
	u32 client;
	u32 parent;
	u32 object;
	u32 class;
	u64 params;
	union {
		struct {
			u32 params_size;
			u32 status;
		} small;
		struct {
			u64 rights;
			u32 params_size;
			u32 flags;
			u32 status;
			u32 pad;
		} large;
	};
};

struct rm_alloc_object {
	u32 client;
	u32 parent;
	u32 object;
	u32 class;
	u32 status;
};

struct rm_memory_params {
	u32 head[16];
	u64 size;
	u64 tail[7];
};

struct rm_free {
	u32 client;
	u32 parent;
	u32 object;
	u32 status;
};

struct rm_control {
	u32 client;
	u32 object;
	u32 command;
	u32 flags;
	u64 params;
	u32 params_size;
	u32 status;
};

struct rm_dup {
	u32 client;
	u32 parent;
	u32 object;
	u32 source_client;
	u32 source_object;
	u32 flags;
	u32 status;
};

struct rm_heap {
	u32 client;
	u32 parent;
	u32 function;
	u32 head[2];
	u32 status;
	u32 middle[5];
	u32 object;
	u32 tail[34];
};

union rm_argument {
	struct rm_alloc alloc;
	struct rm_alloc_object alloc_object;
	struct rm_free free;
	struct rm_control control;
	struct rm_dup dup;
	struct rm_heap heap;
};

struct rm_memory {
	u64 size;
	u32 references;
};

struct rm_object {
	struct list_head node;
	struct rm_memory *memory;
	u32 handle;
	u32 parent;
	u32 class;
};

struct rm_client {
	struct list_head node;
	struct list_head objects;
	struct file *file;
	u32 handle;
};

struct rm_gpu {
	struct proc_dir_entry *proc;
	unsigned int minor;
	char name[16];
};

static unsigned int first_minor;
module_param(first_minor, uint, 0444);
MODULE_PARM_DESC(first_minor, "device minor of the first GPU");

static DEFINE_MUTEX(rm_lock);
static LIST_HEAD(rm_clients);
static struct rm_gpu *rm_gpus[RM_MAX_GPUS];
static struct proc_dir_entry *rm_proc;
static struct proc_dir_entry *rm_proc_gpus;
static struct cdev rm_cdev;
static u64 rm_memory_used;
static u32 rm_next_handle = RM_FIRST_HANDLE;

static struct rm_client *rm_find_client(struct file *file, u32 handle)
{
	struct rm_client *client;

	list_for_each_entry(client, &rm_clients, node) {
		if (client->handle == handle && client->file == file)
			return client;
	}

	return NULL;
}

static bool rm_client_exists(u32 handle)
{
	struct rm_client *client;

	list_for_each_entry(client, &rm_clients, node) {
		if (client->handle == handle)
			return true;
	}

	return false;
}

static struct rm_object *rm_find_object(struct rm_client *client, u32 handle)
{
	struct rm_object *object;

	list_for_each_entry(object, &client->objects, node) {
		if (object->handle == handle)
			return object;
	}

	return NULL;
}

static void rm_put_memory(struct rm_memory *memory)
{
	if (!memory || --memory->references)
		return;

	rm_memory_used -= memory->size;
	kfree(memory);
}

static struct rm_memory *rm_get_memory(u64 size)
{
	struct rm_memory *memory;

	if (!size || size > RM_MEMORY_BYTES || size > RM_MEMORY_BYTES - rm_memory_used)
		return NULL;

	memory = kzalloc(sizeof(*memory), GFP_KERNEL);
	if (!memory)
		return NULL;

	memory->size = size;
	memory->references = 1;
	rm_memory_used += size;
	return memory;
}

static void rm_free_object(struct rm_client *client, u32 handle)
{
	struct rm_object *object;
	bool found;

	do {
		found = false;
		list_for_each_entry(object, &client->objects, node) {
			if (object->parent == handle) {
				rm_free_object(client, object->handle);
				found = true;
				break;
			}
		}
	} while (found);

	object = rm_find_object(client, handle);
	if (!object)
		return;

	list_del(&object->node);
	rm_put_memory(object->memory);
	kfree(object);
}

static void rm_free_client(struct rm_client *client)
{
	rm_free_object(client, client->handle);
	list_del(&client->node);
	kfree(client);
}

static u32 rm_add_client(struct file *file, u32 *handle)
{
	struct rm_client *client;

	if (*handle && rm_client_exists(*handle))
		return RM_DUPLICATE_NAME;

	client = kzalloc(sizeof(*client), GFP_KERNEL);
	if (!client)
		return RM_NO_MEMORY;

	while (!*handle || rm_client_exists(*handle))
		*handle = ++rm_next_handle;

	INIT_LIST_HEAD(&client->objects);
	client->handle = *handle;
	client->file = file;
	list_add(&client->node, &rm_clients);
	return RM_OK;
}

static bool rm_parent_allowed(struct rm_client *client, u32 parent, u32 class)
{
	struct rm_object *object;

	if (parent == client->handle)
		return class != RM_CLASS_SUBDEVICE && class != RM_CLASS_MEMORY;

	object = rm_find_object(client, parent);
	if (!object || class == RM_CLASS_DEVICE)
		return false;

	if (class == RM_CLASS_MEMORY)
		return object->class == RM_CLASS_DEVICE || object->class == RM_CLASS_SUBDEVICE;

	return class != RM_CLASS_SUBDEVICE || object->class == RM_CLASS_DEVICE;
}

static u32 rm_add_object(struct rm_client *client, u32 parent, u32 *handle, u32 class, struct rm_memory *memory)
{
	struct rm_object *object;

	if (!rm_parent_allowed(client, parent, class))
		return RM_INVALID_PARENT;

	if (*handle && (*handle == client->handle || rm_find_object(client, *handle)))
		return RM_DUPLICATE_NAME;

	object = kzalloc(sizeof(*object), GFP_KERNEL);
	if (!object)
		return RM_NO_MEMORY;

	while (!*handle || rm_find_object(client, *handle))
		*handle = ++rm_next_handle;

	object->memory = memory;
	object->handle = *handle;
	object->parent = parent;
	object->class = class;
	list_add(&object->node, &client->objects);
	return RM_OK;
}

static u32 rm_add_memory(struct rm_client *client, u32 parent, u32 *handle, u64 *size)
{
	struct rm_memory *memory;
	u32 status;

	if (*size > RM_MEMORY_BYTES)
		return RM_NO_MEMORY;

	memory = rm_get_memory(ALIGN(*size, RM_MEMORY_ALIGN));
	if (!memory)
		return RM_NO_MEMORY;

	status = rm_add_object(client, parent, handle, RM_CLASS_MEMORY, memory);
	if (status) {
		rm_put_memory(memory);
		return status;
	}

	*size = memory->size;
	return RM_OK;
}

static long rm_alloc(struct file *file, struct rm_alloc *alloc, u32 *status)
{
	void __user *user = u64_to_user_ptr(alloc->params);
	struct rm_memory_params params;
	struct rm_client *client;

	if (alloc->class == RM_CLASS_ROOT || alloc->class == RM_CLASS_ROOT_NON_PRIV ||
	    alloc->class == RM_CLASS_ROOT_CLIENT) {
		alloc->class = RM_CLASS_ROOT_CLIENT;
		*status = rm_add_client(file, &alloc->object);
		return 0;
	}

	client = rm_find_client(file, alloc->client);
	if (!client) {
		*status = RM_INVALID_CLIENT;
		return 0;
	}

	if (alloc->class != RM_CLASS_MEMORY) {
		*status = rm_add_object(client, alloc->parent, &alloc->object, alloc->class, NULL);
		return 0;
	}

	if (copy_from_user(&params, user, sizeof(params)))
		return -EFAULT;

	*status = rm_add_memory(client, alloc->parent, &alloc->object, &params.size);
	if (*status == RM_OK && copy_to_user(user, &params, sizeof(params)))
		return -EFAULT;

	return 0;
}

static void rm_free(struct file *file, struct rm_free *free)
{
	struct rm_client *client = rm_find_client(file, free->client);

	if (!client) {
		free->status = rm_client_exists(free->client) ? RM_INVALID_CLIENT : RM_INVALID_HANDLE;
		return;
	}

	if (free->parent == RM_NO_HANDLE) {
		free->status = RM_INVALID_PARENT;
		return;
	}

	if (free->object == client->handle)
		rm_free_client(client);
	else
		rm_free_object(client, free->object);

	free->status = RM_OK;
}

static void rm_dup(struct file *file, struct rm_dup *dup)
{
	struct rm_client *client = rm_find_client(file, dup->client);
	struct rm_object *source = NULL;
	struct rm_client *owner;

	list_for_each_entry(owner, &rm_clients, node) {
		if (owner->handle == dup->source_client)
			source = rm_find_object(owner, dup->source_object);
	}

	if (!client) {
		dup->status = RM_INVALID_CLIENT;
		return;
	}

	if (!source) {
		dup->status = RM_OBJECT_NOT_FOUND;
		return;
	}

	dup->status = rm_add_object(client, dup->parent, &dup->object, source->class, source->memory);
	if (dup->status == RM_OK && source->memory)
		source->memory->references++;
}

static void rm_heap(struct file *file, struct rm_heap *heap)
{
	struct rm_client *client = rm_find_client(file, heap->client);
	u64 *size = (u64 *)&heap->tail[10];

	if (!client) {
		heap->status = RM_INVALID_CLIENT;
		return;
	}

	switch (heap->function) {
	case RM_HEAP_FREE:
		rm_free_object(client, heap->object);
		heap->status = RM_OK;
		return;
	case RM_HEAP_ALLOC_RANGE:
		size = (u64 *)&heap->tail[8];
		break;
	case RM_HEAP_ALLOC_SIZE:
	case RM_HEAP_ALLOC_TILED:
		break;
	default:
		heap->status = RM_INVALID_ARGUMENT;
		return;
	}

	if (heap->tail[1] & RM_HEAP_VIRTUAL)
		heap->status = RM_OK;
	else
		heap->status = rm_add_memory(client, heap->parent, &heap->object, size);
}

static void rm_control(struct rm_control *control)
{
	control->status = RM_OK;
	if (control->command == RM_CONTROL_SLEEP)
		msleep_interruptible(min_t(u32, control->params_size, RM_MAX_SLEEP_MS));
}

static long rm_call(struct file *file, u32 nr, u32 size, union rm_argument *argument)
{
	long ret = 0;

	if (nr >= RM_ESC_CARD_INFO)
		return 0;

	if (iminor(file_inode(file)) != RM_CONTROL_MINOR)
		return -EINVAL;

	if (nr == RM_ESC_CONTROL) {
		if (size != sizeof(argument->control))
			return -EINVAL;
		rm_control(&argument->control);
		return 0;
	}

	mutex_lock(&rm_lock);
	if (nr == RM_ESC_ALLOC && size == offsetofend(struct rm_alloc, small))
		ret = rm_alloc(file, &argument->alloc, &argument->alloc.small.status);
	else if (nr == RM_ESC_ALLOC && size == offsetofend(struct rm_alloc, large))
		ret = rm_alloc(file, &argument->alloc, &argument->alloc.large.status);
	else if (nr == RM_ESC_ALLOC_OBJECT && size == sizeof(argument->alloc_object)) {
		struct rm_alloc alloc = {
			.client = argument->alloc_object.client,
			.parent = argument->alloc_object.parent,
			.object = argument->alloc_object.object,
			.class = argument->alloc_object.class,
		};

		ret = rm_alloc(file, &alloc, &argument->alloc_object.status);
		argument->alloc_object.object = alloc.object;
	} else if (nr == RM_ESC_FREE && size == sizeof(argument->free))
		rm_free(file, &argument->free);
	else if (nr == RM_ESC_DUP && size == sizeof(argument->dup))
		rm_dup(file, &argument->dup);
	else if (nr == RM_ESC_HEAP && size == sizeof(argument->heap))
		rm_heap(file, &argument->heap);
	else
		ret = -EINVAL;
	mutex_unlock(&rm_lock);

	return ret;
}

static long RM_IOCTL(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *user = (void __user *)arg;
	u32 size = _IOC_SIZE(cmd);
	u32 nr = _IOC_NR(cmd);
	struct rm_xfer xfer;
	void *argument;
	long ret;

	if (_IOC_TYPE(cmd) != 'F')
		return -EINVAL;

	if (nr == RM_ESC_XFER) {
		if (size != sizeof(xfer))
			return -EINVAL;
		if (copy_from_user(&xfer, user, sizeof(xfer)))
			return -EFAULT;
		nr = xfer.nr;
		size = xfer.size;
		user = u64_to_user_ptr(xfer.argument);
	}

	if (size > RM_MAX_ARGUMENT)
		return -EINVAL;

	argument = kzalloc(max_t(size_t, size, sizeof(union rm_argument)), GFP_KERNEL);
	if (!argument)
		return -ENOMEM;

	if (copy_from_user(argument, user, size)) {
		kfree(argument);
		return -EFAULT;
	}

	ret = rm_call(file, nr, size, argument);
	if (ret != -EFAULT && copy_to_user(user, argument, size))
		ret = -EFAULT;

	kfree(argument);
	return ret;
}

static int rm_open(struct inode *inode, struct file *file)
{
	unsigned int minor = iminor(inode);
	int ret = -ENODEV;
	int i;

	if (minor == RM_CONTROL_MINOR)
		return 0;

	mutex_lock(&rm_lock);
	for (i = 0; i < RM_MAX_GPUS; i++) {
		if (rm_gpus[i] && rm_gpus[i]->minor == minor)
			ret = 0;
	}
	mutex_unlock(&rm_lock);

	return ret;
}

static int RM_CLOSE(struct inode *inode, struct file *file)
{
	struct rm_client *client;
	struct rm_client *next;

	mutex_lock(&rm_lock);
	list_for_each_entry_safe(client, next, &rm_clients, node) {
		if (client->file == file)
			rm_free_client(client);
	}
	mutex_unlock(&rm_lock);

	return 0;
}

static const struct file_operations rm_fops = {
	.owner = THIS_MODULE,
	.open = rm_open,
	.release = RM_CLOSE,
	.unlocked_ioctl = RM_IOCTL,
	.compat_ioctl = compat_ptr_ioctl,
};

static int rm_show_gpu(struct seq_file *seq, void *data)
{
	struct rm_gpu *gpu = seq->private;

	seq_puts(seq, "Model: \t\t NVIDIA stub\n");
	seq_puts(seq, "Bus Type: \t PCIe\n");
	seq_printf(seq, "Bus Location: \t %s\n", gpu->name);
	seq_printf(seq, "Device Minor: \t %u\n", gpu->minor);
	seq_puts(seq, "GPU Excluded:\t No\n");
	return 0;
}

static int rm_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct proc_dir_entry *information = NULL;
	struct rm_gpu *gpu;
	int i;

	gpu = kzalloc(sizeof(*gpu), GFP_KERNEL);
	if (!gpu)
		return -ENOMEM;

	mutex_lock(&rm_lock);
	for (i = 0; i < RM_MAX_GPUS && rm_gpus[i]; i++)
		;
	if (i == RM_MAX_GPUS) {
		mutex_unlock(&rm_lock);
		kfree(gpu);
		return -ENOSPC;
	}
	gpu->minor = first_minor + i;
	rm_gpus[i] = gpu;
	mutex_unlock(&rm_lock);

	snprintf(gpu->name, sizeof(gpu->name), "%04x:%02x:%02x.%x", pci_domain_nr(pdev->bus),
		 pdev->bus->number, PCI_SLOT(pdev->devfn), PCI_FUNC(pdev->devfn));
	gpu->proc = proc_mkdir(gpu->name, rm_proc_gpus);
	if (gpu->proc)
		information = proc_create_single_data("information", 0444, gpu->proc, rm_show_gpu, gpu);
	pci_set_drvdata(pdev, gpu);
	if (information)
		return 0;

	proc_remove(gpu->proc);
	mutex_lock(&rm_lock);
	rm_gpus[i] = NULL;
	mutex_unlock(&rm_lock);
	kfree(gpu);
	return -ENOMEM;
}

static void rm_remove(struct pci_dev *pdev)
{
	struct rm_gpu *gpu = pci_get_drvdata(pdev);
	int i;

	proc_remove(gpu->proc);
	mutex_lock(&rm_lock);
	for (i = 0; i < RM_MAX_GPUS; i++) {
		if (rm_gpus[i] == gpu)
			rm_gpus[i] = NULL;
	}
	mutex_unlock(&rm_lock);
	kfree(gpu);
}

static const struct pci_device_id rm_ids[] = {
	{ PCI_DEVICE(0x1234, 0x11e8) },
	{ }
};
MODULE_DEVICE_TABLE(pci, rm_ids);

static struct pci_driver rm_driver = {
	.name = RM_DRIVER_NAME,
	.id_table = rm_ids,
	.probe = rm_probe,
	.remove = rm_remove,
};

static int rm_register(struct module *owner)
{
	int ret;

	rm_proc = proc_mkdir("driver/nvidia", NULL);
	if (!rm_proc)
		return -ENOMEM;

	ret = -ENOMEM;
	rm_proc_gpus = proc_mkdir("gpus", rm_proc);
	if (!rm_proc_gpus)
		goto remove_proc;

	ret = register_chrdev_region(MKDEV(RM_MAJOR, 0), RM_MINORS, "nvidia");
	if (ret)
		goto remove_proc;

	cdev_init(&rm_cdev, &rm_fops);
	rm_cdev.owner = owner;
	ret = cdev_add(&rm_cdev, MKDEV(RM_MAJOR, 0), RM_MINORS);
	if (ret)
		goto unregister_region;

	ret = pci_register_driver(&rm_driver);
	if (ret)
		goto delete_cdev;

	return 0;

delete_cdev:
	cdev_del(&rm_cdev);
unregister_region:
	unregister_chrdev_region(MKDEV(RM_MAJOR, 0), RM_MINORS);
remove_proc:
	proc_remove(rm_proc);
	return ret;
}

static void rm_unregister(void)
{
	pci_unregister_driver(&rm_driver);
	cdev_del(&rm_cdev);
	unregister_chrdev_region(MKDEV(RM_MAJOR, 0), RM_MINORS);
	proc_remove(rm_proc);
}
