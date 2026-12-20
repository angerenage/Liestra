#include <stddef.h>
#include <stdio.h>

#include <protocol/device.h>
#include <system/capability.h>

#include "ps2.h"

/* First context group in the PS/2 driver catalog entry. */
#define PS2_INPUT_CONTEXT DEVICE_DRIVER_CAPABILITY_COUNT

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	cap_id_t device_cap;
	enum device_driver_result result;

	(void)argc;
	(void)argv;
	if (capc <= PS2_INPUT_CONTEXT || capv == NULL || capv[DEVICE_DRIVER_CAPABILITY_DEVICE] == CAP_ID_INVALID ||
			capv[PS2_INPUT_CONTEXT] == CAP_ID_INVALID)
		return 1;
	device_cap = capv[DEVICE_DRIVER_CAPABILITY_DEVICE];
	result = ps2_driver_run(device_cap, capv[PS2_INPUT_CONTEXT]);
	if (cap_drop(device_cap) != SYSCALL_STATUS_OK) result = DEVICE_DRIVER_ERROR;
	if (cap_drop(capv[PS2_INPUT_CONTEXT]) != SYSCALL_STATUS_OK) result = DEVICE_DRIVER_ERROR;
	if (result == DEVICE_DRIVER_UNSUPPORTED) return DEVICE_DRIVER_EXIT_UNSUPPORTED;
	printf("ps2: driver stopped after an error\n");
	return 1;
}
