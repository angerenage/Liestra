#include "admin.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>

#include "server.h"

_Static_assert((int)DM_DRIVER_QUARANTINED == (int)DEVICE_MANAGER_BINDING_QUARANTINED,
		"public binding states must match supervisor states");
_Static_assert((int)DM_DRIVER_CAPABILITY_IO_PORTS == (int)DEVICE_MANAGER_DRIVER_IO_PORTS,
		"public driver capabilities must match catalog capabilities");

static bool reply(const struct cap_request* call, const void* data, size_t size, syscall_status_t status) {
	return channel_reply(call->call_id, data, size, status) == SYSCALL_STATUS_OK;
}

static bool bad_request(const struct cap_request* call) {
	return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
}

static bool has_rights(const struct cap_request* call, cap_rights_t rights) {
	return (call->rights & rights) == rights;
}

static struct dm_driver* catalog_driver(struct dm_driver_catalog* catalog, uint64_t index) {
	struct dm_driver* driver = catalog->drivers;
	while (driver != NULL && index != 0u) {
		driver = driver->next;
		index--;
	}
	return driver;
}

static struct dm_driver* dm_admin_find_driver(struct device_server* server, struct device_manager_driver_id id) {
	if (id.catalog_generation == server->catalog_generation) return catalog_driver(&server->drivers, id.index);
	for (struct dm_retired_driver_catalog* item = server->retired_drivers; item != NULL; item = item->next)
		if (item->generation == id.catalog_generation) return catalog_driver(&item->catalog, id.index);
	return NULL;
}

static bool find_driver_id(struct dm_driver_catalog* catalog, const struct dm_driver* driver, uint64_t* index) {
	uint64_t current = 0u;
	for (const struct dm_driver* item = catalog->drivers; item != NULL; item = item->next, current++) {
		if (item == driver) {
			*index = current;
			return true;
		}
	}
	return false;
}

static struct device_manager_driver_id dm_admin_driver_id(
		struct device_server* server, const struct dm_driver* driver) {
	struct device_manager_driver_id id = {0};
	if (driver == NULL) return id;
	if (find_driver_id(&server->drivers, driver, &id.index)) {
		id.catalog_generation = server->catalog_generation;
		return id;
	}
	for (struct dm_retired_driver_catalog* item = server->retired_drivers; item != NULL; item = item->next) {
		if (find_driver_id(&item->catalog, driver, &id.index)) {
			id.catalog_generation = item->generation;
			return id;
		}
	}
	return (struct device_manager_driver_id){0};
}

syscall_status_t dm_admin_unpublish_device(struct device_server* server, struct dm_device* device) {
	if (device->admin_cap == CAP_ID_INVALID) return SYSCALL_STATUS_OK;
	syscall_status_t status = cap_unpublish(server->endpoint, DM_ADMIN_OBJECT_ID(device->id));
	if (status == SYSCALL_STATUS_OK) device->admin_cap = CAP_ID_INVALID;
	return status;
}

static void fill_device(
		struct device_server* server, const struct dm_device* device, struct device_manager_device_entry* entry) {
	*entry = (struct device_manager_device_entry){
		.id = device->id,
		.parent_id = device->parent == NULL ? DEVICE_MANAGER_DEVICE_ID_NONE : device->parent->id,
	};
	if (device->name.size != 0u) memcpy(entry->name, device->name.data, device->name.size);
	const struct dm_driver_binding* binding = device->binding;
	if (binding == NULL) return;
	entry->driver_id = dm_admin_driver_id(server, binding->driver);
	entry->binding_generation = binding->generation;
	entry->process_id = binding->process_id;
	entry->binding_state = (enum device_manager_binding_state)binding->state;
	entry->restart_count = binding->restart_count;
}

static bool list_devices(struct device_server* server, const struct cap_request* call, const void* data) {
	struct device_manager_list_devices_request request;
	_Alignas(uint64_t) uint8_t buffer[CAP_MAX_RESPONSE_SIZE] = {0};
	struct device_manager_list_devices_response* response = (void*)buffer;
	if (call->request_size != sizeof(request) || call->response_capacity < sizeof(*response)) return bad_request(call);
	memcpy(&request, data, sizeof(request));
	if (request.reserved != 0u) return bad_request(call);
	size_t capacity = call->response_capacity < sizeof(buffer) ? call->response_capacity : sizeof(buffer);
	capacity = (capacity - sizeof(*response)) / sizeof(struct device_manager_device_entry);
	uint64_t index = 0u;
	for (struct dm_device* device = server->state.devices; device != NULL; device = device->next, index++) {
		if (index < request.offset || response->count >= request.length || response->count >= capacity) continue;
		fill_device(server, device, &response->entries[response->count++]);
	}
	response->total = index;
	if (request.length != 0u && request.offset < index && capacity == 0u) {
		response->status = DEVICE_MANAGER_STATUS_BUFFER_TOO_SMALL;
		response->total = 0u;
	}
	return reply(call, buffer, sizeof(*response) + response->count * sizeof(response->entries[0]), SYSCALL_STATUS_OK);
}

static bool list_drivers(struct device_server* server, const struct cap_request* call, const void* data) {
	struct device_manager_list_drivers_request request;
	_Alignas(uint64_t) uint8_t buffer[CAP_MAX_RESPONSE_SIZE] = {0};
	struct device_manager_list_drivers_response* response = (void*)buffer;
	if (call->request_size != sizeof(request) || call->response_capacity < sizeof(*response)) return bad_request(call);
	memcpy(&request, data, sizeof(request));
	if (request.reserved != 0u) return bad_request(call);
	if (request.catalog_generation != server->catalog_generation) {
		response->status = DEVICE_MANAGER_STATUS_STALE_CATALOG;
		return reply(call, buffer, sizeof(*response), SYSCALL_STATUS_OK);
	}
	size_t capacity = call->response_capacity < sizeof(buffer) ? call->response_capacity : sizeof(buffer);
	capacity = (capacity - sizeof(*response)) / sizeof(struct device_manager_driver_entry);
	uint64_t index = 0u;
	for (struct dm_driver* driver = server->drivers.drivers; driver != NULL; driver = driver->next, index++) {
		if (index < request.offset || response->count >= request.length || response->count >= capacity) continue;
		struct device_manager_driver_entry* entry = &response->entries[response->count++];
		entry->id = (struct device_manager_driver_id){.catalog_generation = server->catalog_generation, .index = index};
		entry->root_capabilities = driver->root_capabilities;
		memcpy(entry->name, driver->name.data, driver->name.size);
	}
	response->total = index;
	if (request.length != 0u && request.offset < index && capacity == 0u) {
		response->status = DEVICE_MANAGER_STATUS_BUFFER_TOO_SMALL;
		response->total = 0u;
	}
	return reply(call, buffer, sizeof(*response) + response->count * sizeof(response->entries[0]), SYSCALL_STATUS_OK);
}

static bool get_driver(struct device_server* server, const struct cap_request* call, const void* data) {
	struct device_manager_get_driver_request request;
	_Alignas(uint64_t) uint8_t buffer[CAP_MAX_RESPONSE_SIZE] = {0};
	struct device_manager_get_driver_response* response = (void*)buffer;
	if (call->request_size != sizeof(request) || call->response_capacity < sizeof(*response)) return bad_request(call);
	memcpy(&request, data, sizeof(request));
	if (request.reserved != 0u) return bad_request(call);
	struct dm_driver* driver = dm_admin_find_driver(server, request.driver_id);
	if (driver == NULL) response->status = DEVICE_MANAGER_STATUS_NOT_FOUND;
	else if (driver->executable.size > sizeof(buffer) - sizeof(*response) ||
			 driver->executable.size > call->response_capacity - sizeof(*response))
		response->status = DEVICE_MANAGER_STATUS_BUFFER_TOO_SMALL;
	else {
		response->root_capabilities = driver->root_capabilities;
		response->executable_size = (uint32_t)driver->executable.size;
		memcpy(response->name, driver->name.data, driver->name.size);
		memcpy(response->executable, driver->executable.data, driver->executable.size);
	}
	return reply(call, buffer, sizeof(*response) + response->executable_size, SYSCALL_STATUS_OK);
}

static bool acquire_device(struct device_server* server, const struct cap_request* call, const void* data) {
	struct device_manager_acquire_device_request request;
	struct device_manager_acquire_device_response response = {0};
	const cap_rights_t allowed = CAP_CALL | CAP_READ | CAP_WRITE | CAP_DELEGATE;
	if (call->request_size != sizeof(request) || call->response_capacity < sizeof(response)) return bad_request(call);
	memcpy(&request, data, sizeof(request));
	if ((request.rights & CAP_CALL) == 0u || (request.rights & ~allowed) != 0u) return bad_request(call);
	if (!has_rights(call, request.rights)) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	struct dm_device* device = dm_state_find_device(&server->state, request.device_id);
	if (device == NULL || device->removing) response.status = DEVICE_MANAGER_STATUS_NOT_FOUND;
	else {
		syscall_status_t status = SYSCALL_STATUS_OK;
		if (device->admin_cap == CAP_ID_INVALID)
			status = cap_publish(server->endpoint,
					DM_ADMIN_OBJECT_ID(device->id),
					server->pid,
					allowed,
					CAP_ID_INVALID,
					&device->admin_cap);
		if (status == SYSCALL_STATUS_OK)
			status = cap_delegate(device->admin_cap, call->caller, request.rights, &response.capability);
		if (status != SYSCALL_STATUS_OK) response.status = DEVICE_MANAGER_STATUS_FAILED;
	}
	if (reply(call, &response, sizeof(response), SYSCALL_STATUS_OK)) return true;
	if (response.capability != CAP_ID_INVALID) (void)cap_revoke(response.capability, 0u);
	return false;
}

bool dm_admin_dispatch_manager(struct device_server* server, const struct cap_request* call, const void* data) {
	struct device_manager_request_header header;
	memcpy(&header, data, sizeof(header));
	if (header.op == DEVICE_MANAGER_OP_ACQUIRE_DEVICE) return acquire_device(server, call, data);
	if (!has_rights(call, CAP_READ)) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	switch (header.op) {
	case DEVICE_MANAGER_OP_LIST_DEVICES:
		return list_devices(server, call, data);
	case DEVICE_MANAGER_OP_LIST_DRIVERS:
		return list_drivers(server, call, data);
	case DEVICE_MANAGER_OP_GET_DRIVER:
		return get_driver(server, call, data);
	default:
		return bad_request(call);
	}
}

bool dm_admin_dispatch_device(
		struct device_server* server, struct dm_device* device, const struct cap_request* call, const void* data) {
	struct device_manager_device_request_header header;
	if (call->request_size < sizeof(header) || data == NULL) return bad_request(call);
	memcpy(&header, data, sizeof(header));
	if (header.op == DEVICE_MANAGER_DEVICE_OP_INFO) {
		struct device_manager_device_info_response response = {0};
		struct device_manager_device_entry entry;
		if (!has_rights(call, CAP_READ)) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(struct device_manager_device_info_request) ||
				call->response_capacity < sizeof(response))
			return bad_request(call);
		fill_device(server, device, &entry);
		response.binding_state = entry.binding_state;
		response.id = entry.id;
		response.parent_id = entry.parent_id;
		response.binding_generation = entry.binding_generation;
		response.process_id = entry.process_id;
		response.driver_id = entry.driver_id;
		response.restart_count = entry.restart_count;
		memcpy(response.name, entry.name, sizeof(response.name));
		return reply(call, &response, sizeof(response), SYSCALL_STATUS_OK);
	}
	if (!has_rights(call, CAP_WRITE)) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	struct device_manager_device_action_response response = {0};
	if (call->response_capacity < sizeof(response)) return bad_request(call);
	if (header.op == DEVICE_MANAGER_DEVICE_OP_SKIP_DRIVER || header.op == DEVICE_MANAGER_DEVICE_OP_RESTART_DRIVER) {
		struct device_manager_device_skip_driver_request request;
		if (call->request_size != sizeof(request)) return bad_request(call);
		memcpy(&request, data, sizeof(request));
		if (request.reserved != 0u) return bad_request(call);
		response.status = dm_supervisor_admin_action(server,
				device,
				header.op == DEVICE_MANAGER_DEVICE_OP_SKIP_DRIVER ? DM_ADMIN_ACTION_SKIP : DM_ADMIN_ACTION_RESTART,
				request.binding_generation,
				NULL);
	}
	else if (header.op == DEVICE_MANAGER_DEVICE_OP_SELECT_DRIVER) {
		struct device_manager_device_select_driver_request request;
		if (call->request_size != sizeof(request)) return bad_request(call);
		memcpy(&request, data, sizeof(request));
		if (request.reserved != 0u) return bad_request(call);
		response.status = dm_supervisor_admin_action(server,
				device,
				DM_ADMIN_ACTION_SELECT,
				request.binding_generation,
				dm_admin_find_driver(server, request.driver_id));
	}
	else return bad_request(call);
	return reply(call, &response, sizeof(response), SYSCALL_STATUS_OK);
}
