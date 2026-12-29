#define RM_DRIVER_NAME	"nvidia"
#define RM_IOCTL	nvidia_unlocked_ioctl
#define RM_CLOSE	nvidia_close

#include "nvidia.h"
#include "rm.h"

int nvidia_stub_major(void)
{
	return RM_MAJOR;
}
EXPORT_SYMBOL_GPL(nvidia_stub_major);

static int __init nvidia_stub_init(void)
{
	return rm_register(NULL);
}

static void __exit nvidia_stub_exit(void)
{
	rm_unregister();
}

module_init(nvidia_stub_init);
module_exit(nvidia_stub_exit);
MODULE_DESCRIPTION("Stub of nvidia.ko for kubenpu tests");
MODULE_LICENSE("GPL");
