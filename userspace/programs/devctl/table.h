#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#include <protocol/device_manager_control.h>

/* A device summary and its optional resolved driver name. */
struct devctl_device_row {
	struct device_manager_device_entry entry;
	char driver_name[DRIVER_NAME_MAX + 1u];
};

/* Return the display name for a supervisor binding state. */
const char* devctl_binding_name(enum device_manager_binding_state state);

/* Print a binding state, optionally using terminal colors. */
void devctl_print_binding(FILE* output, enum device_manager_binding_state state, bool color);

/* Print the names of the requested driver root capabilities. */
void devctl_print_root_capabilities(FILE* output, uint32_t capabilities);

/* Print aligned device summaries. */
void devctl_print_devices(FILE* output, const struct devctl_device_row* rows, size_t count, bool color);

/* Print aligned driver summaries. */
void devctl_print_drivers(FILE* output, const struct device_manager_driver_entry* rows, size_t count);
