#include "../src/admin.h"

#include <string.h>

#include <system/capability.h>
#include <system/channel.h>

#include <criterion/criterion.h>

#include "../src/server.h"

static _Alignas(uint64_t) uint8_t result[CAP_MAX_RESPONSE_SIZE];
static size_t result_size;
static syscall_status_t result_status;
static unsigned publish_count;
static cap_rights_t delegated_rights;
static enum dm_admin_action last_action;
static uint64_t last_generation;
static struct dm_driver* last_driver;

syscall_status_t channel_reply(cap_call_id_t id, const void* data, size_t size, syscall_status_t status) {
	(void)id;
	result_size = size;
	result_status = status;
	if (size != 0u) memcpy(result, data, size);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_publish(channel_id_t endpoint, uint64_t object, process_id_t target, cap_rights_t rights,
		cap_id_t parent, cap_id_t* out) {
	(void)endpoint;
	(void)object;
	(void)target;
	(void)rights;
	(void)parent;
	publish_count++;
	*out = 42u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	(void)source;
	(void)target;
	delegated_rights = rights;
	*out = 43u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object) {
	(void)endpoint;
	(void)object;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	(void)cap;
	(void)rights;
	return SYSCALL_STATUS_OK;
}

struct dm_device* dm_state_find_device(const struct dm_state* state, uint64_t id) {
	for (struct dm_device* device = state->devices; device != NULL; device = device->next)
		if (device->id == id) return device;
	return NULL;
}

enum device_manager_status dm_supervisor_admin_action(struct device_server* server, struct dm_device* device,
		enum dm_admin_action action, uint64_t generation, struct dm_driver* driver) {
	(void)server;
	(void)device;
	last_action = action;
	last_generation = generation;
	last_driver = driver;
	return DEVICE_MANAGER_STATUS_OK;
}

Test(device_manager_admin, lists_device_summaries_and_limits_page_size) {
	struct dm_device second = {.id = 2u, .name = {.data = "second", .size = 6u}};
	struct dm_device first = {.id = 1u, .name = {.data = "first", .size = 5u}, .next = &second};
	struct device_server server = {.state = {.devices = &first}};
	struct device_manager_list_devices_request request = {
		.header.op = DEVICE_MANAGER_OP_LIST_DEVICES,
		.length = 10u,
	};
	struct cap_request call = {
		.rights = CAP_CALL | CAP_READ,
		.request_size = sizeof(request),
		.response_capacity =
				sizeof(struct device_manager_list_devices_response) + sizeof(struct device_manager_device_entry)
	};
	cr_assert(dm_admin_dispatch_manager(&server, &call, &request));
	const struct device_manager_list_devices_response* response = (const void*)result;
	cr_assert_eq(result_status, SYSCALL_STATUS_OK);
	cr_assert_eq(response->total, 2u);
	cr_assert_eq(response->count, 1u);
	cr_assert_eq(response->entries[0].id, 1u);
	cr_assert_str_eq(response->entries[0].name, "first");
	request.offset = 1u;
	cr_assert(dm_admin_dispatch_manager(&server, &call, &request));
	cr_assert_eq(response->entries[0].id, 2u);
	cr_assert_str_eq(response->entries[0].name, "second");
	call.response_capacity = sizeof(*response);
	cr_assert(dm_admin_dispatch_manager(&server, &call, &request));
	cr_assert_eq(response->status, DEVICE_MANAGER_STATUS_BUFFER_TOO_SMALL);
	cr_assert_eq(response->total, 0u);
}

Test(device_manager_admin, catalog_generations_and_retired_driver_lookup) {
	struct dm_driver old = {.name = {.data = "old", .size = 3u}, .executable = {.data = "/old", .size = 4u}};
	struct dm_driver current = {.name = {.data = "new", .size = 3u}};
	struct dm_retired_driver_catalog retired = {.generation = 1u, .catalog = {.drivers = &old}};
	struct device_server server = {
		.catalog_generation = 2u, .drivers = {.drivers = &current}, .retired_drivers = &retired
	};
	struct device_manager_list_drivers_request request = {
		.header.op = DEVICE_MANAGER_OP_LIST_DRIVERS,
		.catalog_generation = 1u,
		.length = 1u,
	};
	struct cap_request call = {
		.rights = CAP_CALL | CAP_READ, .request_size = sizeof(request), .response_capacity = sizeof(result)
	};
	cr_assert(dm_admin_dispatch_manager(&server, &call, &request));
	cr_assert_eq(((struct device_manager_list_drivers_response*)result)->status, DEVICE_MANAGER_STATUS_STALE_CATALOG);
	request.catalog_generation = 2u;
	cr_assert(dm_admin_dispatch_manager(&server, &call, &request));
	struct device_manager_list_drivers_response* response = (void*)result;
	cr_assert_eq(response->count, 1u);
	cr_assert_str_eq(response->entries[0].name, "new");
	struct device_manager_get_driver_request get = {
		.header.op = DEVICE_MANAGER_OP_GET_DRIVER, .driver_id = {.catalog_generation = 1u, .index = 0u}
	};
	call.request_size = sizeof(get);
	cr_assert(dm_admin_dispatch_manager(&server, &call, &get));
	struct device_manager_get_driver_response* info = (void*)result;
	cr_assert_eq(info->status, DEVICE_MANAGER_STATUS_OK);
	cr_assert_str_eq(info->name, "old");
	cr_assert_eq(info->executable_size, 4u);
	cr_assert_arr_eq(info->executable, "/old", 4u);
}

Test(device_manager_admin, acquisition_checks_rights_and_reuses_object) {
	struct dm_device device = {.id = 1u};
	struct device_server server = {.state = {.devices = &device}};
	struct device_manager_acquire_device_request request = {
		.header.op = DEVICE_MANAGER_OP_ACQUIRE_DEVICE, .rights = CAP_CALL | CAP_WRITE, .device_id = 1u
	};
	struct cap_request call = {
		.rights = CAP_CALL | CAP_READ,
		.request_size = sizeof(request),
		.response_capacity = sizeof(struct device_manager_acquire_device_response)
	};
	publish_count = 0u;
	cr_assert(dm_admin_dispatch_manager(&server, &call, &request));
	cr_assert_eq(result_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(publish_count, 0u);
	call.rights |= CAP_WRITE;
	cr_assert(dm_admin_dispatch_manager(&server, &call, &request));
	cr_assert_eq(((struct device_manager_acquire_device_response*)result)->capability, 43u);
	cr_assert_eq(delegated_rights, request.rights);
	cr_assert(dm_admin_dispatch_manager(&server, &call, &request));
	cr_assert_eq(publish_count, 1u);
	cr_assert_eq(dm_admin_unpublish_device(&server, &device), SYSCALL_STATUS_OK);
	cr_assert_eq(device.admin_cap, CAP_ID_INVALID);
}

Test(device_manager_admin, device_actions_require_write_and_select_the_exact_catalog_driver) {
	struct dm_driver driver = {.name = {.data = "driver", .size = 6u}};
	struct dm_device device = {.id = 7u};
	struct device_server server = {.catalog_generation = 3u, .drivers = {.drivers = &driver}};
	struct device_manager_device_select_driver_request request = {
		.header.op = DEVICE_MANAGER_DEVICE_OP_SELECT_DRIVER,
		.binding_generation = 9u,
		.driver_id = {.catalog_generation = 3u, .index = 0u},
	};
	struct cap_request call = {
		.rights = CAP_CALL | CAP_READ,
		.request_size = sizeof(request),
		.response_capacity = sizeof(struct device_manager_device_action_response)
	};
	last_action = DM_ADMIN_ACTION_NONE;
	cr_assert(dm_admin_dispatch_device(&server, &device, &call, &request));
	cr_assert_eq(result_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(last_action, DM_ADMIN_ACTION_NONE);
	call.rights |= CAP_WRITE;
	cr_assert(dm_admin_dispatch_device(&server, &device, &call, &request));
	cr_assert_eq(result_status, SYSCALL_STATUS_OK);
	cr_assert_eq(last_action, DM_ADMIN_ACTION_SELECT);
	cr_assert_eq(last_generation, 9u);
	cr_assert_eq(last_driver, &driver);
}
