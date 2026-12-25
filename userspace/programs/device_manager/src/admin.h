#pragma once

#include <stdbool.h>
#include <stdint.h>

#include <base/cap.h>
#include <base/syscall.h>

#include "device.h"

struct cap_request;
struct device_server;

/* Administration objects use a disjoint object-ID range. */
#define DM_ADMIN_OBJECT_ID(id) (DEVICE_ADMIN_OBJECT_BASE | (id))

/* Dispatch a manager-level administration request. */
bool dm_admin_dispatch_manager(struct device_server* server, const struct cap_request* call, const void* data);

/* Dispatch a request on a device administration object. */
bool dm_admin_dispatch_device(
		struct device_server* server, struct dm_device* device, const struct cap_request* call, const void* data);

/* Withdraw a device's administration object, if published. */
syscall_status_t dm_admin_unpublish_device(struct device_server* server, struct dm_device* device);
