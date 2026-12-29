#define RM_DRIVER_NAME	"nvidia_rs"
#define RM_IOCTL	nv_rs_rmapi_ioctl_entry
#define RM_CLOSE	nv_rs_rmapi_release_entry
#define UVM_IOCTL	nv_rs_uvm_ioctl_entry

#include "rm.h"
#include "uvm.h"

static int __init nvidia_rs_stub_init(void)
{
	struct kobject *module = &THIS_MODULE->mkobj.kobj;
	int ret;

	ret = rm_register(THIS_MODULE);
	if (ret)
		return ret;

	ret = uvm_register(THIS_MODULE);
	if (ret)
		goto unregister_rm;

	ret = sysfs_create_link(module->parent, module, "nvidia");
	if (ret)
		goto unregister_uvm;

	return 0;

unregister_uvm:
	uvm_unregister();
unregister_rm:
	rm_unregister();
	return ret;
}

static void __exit nvidia_rs_stub_exit(void)
{
	sysfs_remove_link(THIS_MODULE->mkobj.kobj.parent, "nvidia");
	uvm_unregister();
	rm_unregister();
}

module_init(nvidia_rs_stub_init);
module_exit(nvidia_rs_stub_exit);
MODULE_DESCRIPTION("Stub of nvdriver for kubenpu tests");
MODULE_LICENSE("GPL");
