#define UVM_IOCTL	uvm_unlocked_ioctl_entry

#include "nvidia.h"
#include "uvm.h"

static int __init nvidia_uvm_stub_init(void)
{
	if (nvidia_stub_major() <= 0)
		return -ENODEV;

	return uvm_register(NULL);
}

static void __exit nvidia_uvm_stub_exit(void)
{
	uvm_unregister();
}

module_init(nvidia_uvm_stub_init);
module_exit(nvidia_uvm_stub_exit);
MODULE_DESCRIPTION("Stub of nvidia-uvm.ko for kubenpu tests");
MODULE_LICENSE("GPL");
