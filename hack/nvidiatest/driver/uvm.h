#include <linux/cdev.h>
#include <linux/fs.h>
#include <linux/module.h>

#define UVM_MINORS	2
#define UVM_ESC_REGISTER_GPU	37
#define UVM_ESC_PAGEABLE_MEM_ACCESS	39
#define UVM_ESC_MM_INITIALIZE	75
#define UVM_ESC_INITIALIZE	0x30000001
#define UVM_ESC_DEINITIALIZE	0x30000002

static struct cdev uvm_cdev;
static dev_t uvm_region;

static long UVM_IOCTL(struct file *file, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case UVM_ESC_REGISTER_GPU:
	case UVM_ESC_PAGEABLE_MEM_ACCESS:
	case UVM_ESC_MM_INITIALIZE:
	case UVM_ESC_INITIALIZE:
	case UVM_ESC_DEINITIALIZE:
		return 0;
	}

	return -EINVAL;
}

static const struct file_operations uvm_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = UVM_IOCTL,
	.compat_ioctl = compat_ptr_ioctl,
};

static int uvm_register(struct module *owner)
{
	int ret;

	ret = alloc_chrdev_region(&uvm_region, 0, UVM_MINORS, "nvidia-uvm");
	if (ret)
		return ret;

	cdev_init(&uvm_cdev, &uvm_fops);
	uvm_cdev.owner = owner;
	ret = cdev_add(&uvm_cdev, uvm_region, 1);
	if (ret)
		unregister_chrdev_region(uvm_region, UVM_MINORS);

	return ret;
}

static void uvm_unregister(void)
{
	cdev_del(&uvm_cdev);
	unregister_chrdev_region(uvm_region, UVM_MINORS);
}
