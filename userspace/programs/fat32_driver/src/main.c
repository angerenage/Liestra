#include <stddef.h>

#include <protocol/device.h>
#include <system/capability.h>

#include "fat32.h"

/* First context group in both FAT32 catalog entries. */
#define FAT32_MOUNT_CONTEXT DEVICE_DRIVER_CAPABILITY_COUNT

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	cap_id_t device_cap;
	enum device_driver_result result;

	(void)argc;
	(void)argv;
	if (capc <= FAT32_MOUNT_CONTEXT || capv == NULL || capv[DEVICE_DRIVER_CAPABILITY_DEVICE] == CAP_ID_INVALID ||
			capv[FAT32_MOUNT_CONTEXT] == CAP_ID_INVALID)
		return 1;
	device_cap = capv[DEVICE_DRIVER_CAPABILITY_DEVICE];
	result = fat32_driver_run(device_cap, capv[FAT32_MOUNT_CONTEXT]);
	if (cap_drop(device_cap) != SYSCALL_STATUS_OK) result = DEVICE_DRIVER_ERROR;
	if (cap_drop(capv[FAT32_MOUNT_CONTEXT]) != SYSCALL_STATUS_OK) result = DEVICE_DRIVER_ERROR;
	if (result == DEVICE_DRIVER_UNSUPPORTED) return DEVICE_DRIVER_EXIT_UNSUPPORTED;
	return 1;
}
