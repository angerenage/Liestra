#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <protocol/context_manager.h>
#include <protocol/device_manager_control.h>
#include <protocol/identity_manager.h>
#include <system/capability.h>
#include <runtime/context.h>
#include <runtime/identity_manager.h>
#include <runtime/registry.h>

#include "table.h"

#define PAGE_LENGTH 12u

static void usage(void) {
	puts("Usage: devctl device list\n"
		 "       devctl device show|restart|skip DEVICE\n"
		 "       devctl device select DEVICE DRIVER\n"
		 "       devctl driver list\n"
		 "       devctl driver show DRIVER\n"
		 "DEVICE and DRIVER are names. Use @ID or @GENERATION:INDEX if needed.\n"
		 "Use name:NAME for names beginning with @ or name:. IDs are temporary.\n"
		 "\n"
		 "--no-color disables status colors.");
}

static bool number(const char* text, const char** end, uint64_t* value) {
	uint64_t result = 0u;
	const char* p = text;
	if (*p < '0' || *p > '9') return false;
	while (*p >= '0' && *p <= '9') {
		uint64_t digit = (uint64_t)(*p++ - '0');
		if (result > (UINT64_MAX - digit) / 10u) return false;
		result = result * 10u + digit;
	}
	*end = p;
	*value = result;
	return true;
}

static bool device_id(const char* text, uint64_t* id) {
	const char* end;
	return number(text, &end, id) && *end == '\0' && *id != 0u;
}

static bool driver_id(const char* text, struct device_manager_driver_id* id) {
	const char* end;
	return number(text, &end, &id->catalog_generation) && *end == ':' && number(end + 1, &end, &id->index) &&
	       *end == '\0' && id->catalog_generation != 0u;
}

static const char* status_name(enum device_manager_status status) {
	switch (status) {
	case DEVICE_MANAGER_STATUS_OK:
		return "ok";
	case DEVICE_MANAGER_STATUS_NOT_FOUND:
		return "not found";
	case DEVICE_MANAGER_STATUS_STALE_CATALOG:
		return "catalog changed; list drivers again";
	case DEVICE_MANAGER_STATUS_STALE_BINDING:
		return "binding changed; inspect the device and retry";
	case DEVICE_MANAGER_STATUS_INVALID_STATE:
		return "invalid device state";
	case DEVICE_MANAGER_STATUS_NOT_COMPATIBLE:
		return "driver does not match the device";
	case DEVICE_MANAGER_STATUS_BUFFER_TOO_SMALL:
		return "response is too large";
	case DEVICE_MANAGER_STATUS_FAILED:
		return "operation failed";
	default:
		return "invalid response status";
	}
}

static bool call(cap_id_t cap, const void* request, size_t size, void* response, size_t capacity, size_t* returned) {
	syscall_status_t status = cap_call(cap, request, size, response, capacity, returned);
	if (status == SYSCALL_STATUS_OK) return true;
	fprintf(stderr, "devctl: request failed (transport %u)\n", (unsigned)status);
	return false;
}

static bool result_ok(enum device_manager_status status) {
	if (status == DEVICE_MANAGER_STATUS_OK) return true;
	fprintf(stderr, "devctl: %s\n", status_name(status));
	return false;
}

static bool valid_name(const char* name, size_t size) {
	return memchr(name, '\0', size) != NULL;
}

static bool color_output = true;

/* Grow a list without losing the previous allocation on failure. */
static void* append_row(void* rows, size_t* count, size_t* capacity, size_t row_size, const void* row) {
	if (*count == *capacity) {
		if (*capacity > SIZE_MAX / 2u) return NULL;
		size_t next = *capacity == 0u ? PAGE_LENGTH : *capacity * 2u;
		if (next > SIZE_MAX / row_size) return NULL;
		void* resized = realloc(rows, next * row_size);
		if (resized == NULL) return NULL;
		rows = resized;
		*capacity = next;
	}
	memcpy((uint8_t*)rows + *count * row_size, row, row_size);
	(*count)++;
	return rows;
}

static bool open_manager(cap_id_t* out, cap_id_t* out_context) {
	static const struct registry_protocol_query identity_query = {
		.namespace_path = IDENTITY_MANAGER_NAMESPACE,
		.protocol = IDENTITY_MANAGER_PROTOCOL_NAME,
		.major = 1u,
	};
	static const struct registry_protocol_query manager_query = {
		.namespace_path = DEVICE_MANAGER_NAMESPACE,
		.protocol = DEVICE_MANAGER_PROTOCOL_NAME,
		.major = 1u,
	};
	struct registry_service_handle identity = {.capability = CAP_ID_INVALID};
	struct registry_service_handle manager = {.capability = CAP_ID_INVALID};
	struct identity_group_info group;
	cap_id_t context = CAP_ID_INVALID;
	struct registry_call_result result = registry_acquire(&identity_query, IDENTITY_MANAGER_SERVICE_NAME, &identity);
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != REGISTRY_STATUS_OK) {
		fprintf(stderr, "devctl: cannot acquire identity manager\n");
		goto fail;
	}
	syscall_status_t status = identity_find_group(identity.capability, "device-admin", &group);
	if (status == SYSCALL_STATUS_OK)
		status = identity_elevate(
				identity.capability, context_get_capability(), group.gid, CONTEXT_DEFAULT_RIGHTS, &context);
	if (status != SYSCALL_STATUS_OK || context == CAP_ID_INVALID) {
		fprintf(stderr, "devctl: device-admin elevation failed (%u)\n", (unsigned)status);
		goto fail;
	}
	result = registry_acquire_in_context(context, &manager_query, DEVICE_MANAGER_SERVICE_NAME, &manager);
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != REGISTRY_STATUS_OK ||
			manager.capability == CAP_ID_INVALID) {
		fprintf(stderr, "devctl: cannot acquire device manager\n");
		goto fail;
	}
	*out = manager.capability;
	*out_context = context;
	(void)cap_drop(identity.capability);
	return true;
fail:
	if (manager.capability != CAP_ID_INVALID) (void)cap_drop(manager.capability);
	if (context != CAP_ID_INVALID) (void)cap_drop(context);
	if (identity.capability != CAP_ID_INVALID) (void)cap_drop(identity.capability);
	return false;
}

static bool catalog_generation(cap_id_t manager, uint64_t* generation) {
	struct device_manager_catalog_info_request request = {.header.op = DEVICE_MANAGER_OP_CATALOG_INFO};
	struct device_manager_catalog_info response;
	size_t size = 0u;
	if (!call(manager, &request, sizeof(request), &response, sizeof(response), &size)) return false;
	if (size != sizeof(response) || response.generation == 0u) {
		fputs("devctl: invalid catalog response\n", stderr);
		return false;
	}
	*generation = response.generation;
	return true;
}

/* A selected driver can come from an older catalog, so resolve its exact ID. */
static bool driver_name(cap_id_t manager, struct device_manager_driver_id id, char* out) {
	union {
		uint64_t alignment;
		uint8_t bytes[CAP_MAX_RESPONSE_SIZE];
	} buffer;
	struct device_manager_get_driver_request request = {.header.op = DEVICE_MANAGER_OP_GET_DRIVER, .driver_id = id};
	size_t size = 0u;
	if (cap_call(manager, &request, sizeof(request), buffer.bytes, sizeof(buffer.bytes), &size) != SYSCALL_STATUS_OK)
		return false;
	const struct device_manager_get_driver_response* response = (const void*)buffer.bytes;
	if (size < sizeof(*response) || response->status != DEVICE_MANAGER_STATUS_OK ||
			response->executable_size > sizeof(buffer.bytes) - sizeof(*response) ||
			size != sizeof(*response) + response->executable_size ||
			!valid_name(response->name, sizeof(response->name)))
		return false;
	memcpy(out, response->name, sizeof(response->name));
	return true;
}

/* A name lookup scans every page so duplicate device names are never selected silently. */
static bool devices(cap_id_t manager, const char* name, uint64_t* found) {
	union {
		uint64_t alignment;
		uint8_t bytes[sizeof(struct device_manager_list_devices_response) +
					  PAGE_LENGTH * sizeof(struct device_manager_device_entry)];
	} buffer;
	struct device_manager_list_devices_request request = {
		.header.op = DEVICE_MANAGER_OP_LIST_DEVICES, .length = PAGE_LENGTH
	};
	uint64_t total = 0u, matches = 0u;
	struct devctl_device_row* rows = NULL;
	size_t count = 0u, capacity = 0u;
	for (;;) {
		size_t size = 0u;
		if (!call(manager, &request, sizeof(request), buffer.bytes, sizeof(buffer.bytes), &size)) goto fail;
		struct device_manager_list_devices_response* response = (void*)buffer.bytes;
		if (size < sizeof(*response) || response->reserved != 0u || response->status > DEVICE_MANAGER_STATUS_FAILED ||
				response->count > PAGE_LENGTH ||
				size != sizeof(*response) + response->count * sizeof(response->entries[0])) {
			fputs("devctl: invalid device list response\n", stderr);
			goto fail;
		}
		if (!result_ok(response->status)) goto fail;
		if (request.offset != 0u && total != response->total) {
			fputs("devctl: device list changed; retry\n", stderr);
			goto fail;
		}
		total = response->total;
		if (request.offset > total || response->count > total - request.offset ||
				(response->count == 0u && request.offset < total)) {
			fputs("devctl: incomplete device list\n", stderr);
			goto fail;
		}
		for (uint64_t i = 0u; i < response->count; i++) {
			const struct device_manager_device_entry* entry = &response->entries[i];
			if (entry->id == 0u || !valid_name(entry->name, sizeof(entry->name)) ||
					entry->binding_state > DEVICE_MANAGER_BINDING_QUARANTINED) {
				fputs("devctl: invalid device entry\n", stderr);
				goto fail;
			}
			if (name == NULL) {
				struct devctl_device_row row = {.entry = *entry};
				if (entry->driver_id.catalog_generation != 0u)
					(void)driver_name(manager, entry->driver_id, row.driver_name);
				void* resized = append_row(rows, &count, &capacity, sizeof(row), &row);
				if (resized == NULL) {
					fputs("devctl: unable to allocate device list\n", stderr);
					goto fail;
				}
				rows = resized;
			}
			else if (strcmp(entry->name, name) == 0) {
				*found = entry->id;
				matches++;
			}
		}
		request.offset += response->count;
		if (request.offset == total) break;
	}
	if (name == NULL) {
		devctl_print_devices(stdout, rows, count, color_output);
		free(rows);
		return true;
	}
	if (matches == 1u) return true;
	fprintf(stderr, "devctl: device name '%s' %s\n", name, matches == 0u ? "not found" : "is ambiguous; use an ID");
	goto fail;
fail:
	free(rows);
	return false;
}

static bool drivers(cap_id_t manager, const char* name, struct device_manager_driver_id* found) {
	union {
		uint64_t alignment;
		uint8_t bytes[sizeof(struct device_manager_list_drivers_response) +
					  PAGE_LENGTH * sizeof(struct device_manager_driver_entry)];
	} buffer;
	struct device_manager_list_drivers_request request = {
		.header.op = DEVICE_MANAGER_OP_LIST_DRIVERS, .length = PAGE_LENGTH
	};
	uint64_t total = 0u, matches = 0u;
	struct device_manager_driver_entry* rows = NULL;
	size_t count = 0u, capacity = 0u;
	if (!catalog_generation(manager, &request.catalog_generation)) goto fail;
	for (;;) {
		size_t size = 0u;
		if (!call(manager, &request, sizeof(request), buffer.bytes, sizeof(buffer.bytes), &size)) goto fail;
		struct device_manager_list_drivers_response* response = (void*)buffer.bytes;
		if (size < sizeof(*response) || response->reserved != 0u || response->status > DEVICE_MANAGER_STATUS_FAILED ||
				response->count > PAGE_LENGTH ||
				size != sizeof(*response) + response->count * sizeof(response->entries[0])) {
			fputs("devctl: invalid driver list response\n", stderr);
			goto fail;
		}
		if (!result_ok(response->status)) goto fail;
		if (request.offset != 0u && total != response->total) {
			fputs("devctl: driver list changed; retry\n", stderr);
			goto fail;
		}
		total = response->total;
		if (request.offset > total || response->count > total - request.offset ||
				(response->count == 0u && request.offset < total)) {
			fputs("devctl: incomplete driver list\n", stderr);
			goto fail;
		}
		for (uint64_t i = 0u; i < response->count; i++) {
			const struct device_manager_driver_entry* entry = &response->entries[i];
			if (entry->id.catalog_generation != request.catalog_generation || entry->id.index != request.offset + i ||
					entry->reserved != 0u || !valid_name(entry->name, sizeof(entry->name))) {
				fputs("devctl: invalid driver entry\n", stderr);
				goto fail;
			}
			if (name == NULL) {
				void* resized = append_row(rows, &count, &capacity, sizeof(*entry), entry);
				if (resized == NULL) {
					fputs("devctl: unable to allocate driver list\n", stderr);
					goto fail;
				}
				rows = resized;
			}
			else if (strcmp(entry->name, name) == 0) {
				*found = entry->id;
				matches++;
			}
		}
		request.offset += response->count;
		if (request.offset == total) break;
	}
	if (name == NULL) {
		devctl_print_drivers(stdout, rows, count);
		free(rows);
		return true;
	}
	if (matches == 1u) return true;
	fprintf(stderr, "devctl: driver name '%s' %s\n", name, matches == 0u ? "not found" : "is ambiguous; use an ID");
	goto fail;
fail:
	free(rows);
	return false;
}

static bool resolve_device(cap_id_t manager, const char* text, uint64_t* id) {
	if (text[0] == '@') {
		if (device_id(text + 1, id)) return true;
		fprintf(stderr, "devctl: invalid device ID '%s'\n", text);
		return false;
	}
	if (strncmp(text, "name:", 5u) == 0) text += 5;
	if (*text == '\0') {
		fputs("devctl: device name cannot be empty; use @ID\n", stderr);
		return false;
	}
	return devices(manager, text, id);
}

static bool resolve_driver(cap_id_t manager, const char* text, struct device_manager_driver_id* id) {
	if (text[0] == '@') {
		if (driver_id(text + 1, id)) return true;
		fprintf(stderr, "devctl: invalid driver ID '%s'\n", text);
		return false;
	}
	if (strncmp(text, "name:", 5u) == 0) text += 5;
	if (*text == '\0') {
		fputs("devctl: driver name cannot be empty\n", stderr);
		return false;
	}
	return drivers(manager, text, id);
}

static bool acquire_device(cap_id_t manager, uint64_t id, bool write, cap_id_t* out) {
	struct device_manager_acquire_device_request request = {
		.header.op = DEVICE_MANAGER_OP_ACQUIRE_DEVICE,
		.rights = CAP_CALL | CAP_READ | (write ? CAP_WRITE : 0u),
		.device_id = id,
	};
	struct device_manager_acquire_device_response response = {0};
	size_t size = 0u;
	if (!call(manager, &request, sizeof(request), &response, sizeof(response), &size)) return false;
	if (size != sizeof(response) || response.reserved != 0u || response.status > DEVICE_MANAGER_STATUS_FAILED ||
			(response.status == DEVICE_MANAGER_STATUS_OK && response.capability == CAP_ID_INVALID) ||
			(response.status != DEVICE_MANAGER_STATUS_OK && response.capability != CAP_ID_INVALID)) {
		fputs("devctl: invalid device acquisition response\n", stderr);
		return false;
	}
	if (!result_ok(response.status)) return false;
	*out = response.capability;
	return true;
}

static bool device_info(cap_id_t device, uint64_t id, struct device_manager_device_info_response* response) {
	struct device_manager_device_info_request request = {.header.op = DEVICE_MANAGER_DEVICE_OP_INFO};
	size_t size = 0u;
	memset(response, 0, sizeof(*response));
	if (!call(device, &request, sizeof(request), response, sizeof(*response), &size)) return false;
	if (size != sizeof(*response) || response->status > DEVICE_MANAGER_STATUS_FAILED ||
			(response->status == DEVICE_MANAGER_STATUS_OK &&
					(response->id != id || response->binding_state > DEVICE_MANAGER_BINDING_QUARANTINED ||
							!valid_name(response->name, sizeof(response->name))))) {
		fputs("devctl: invalid device information response\n", stderr);
		return false;
	}
	return result_ok(response->status);
}

static bool show_driver(cap_id_t manager, struct device_manager_driver_id id) {
	union {
		uint64_t alignment;
		uint8_t bytes[CAP_MAX_RESPONSE_SIZE];
	} buffer;
	struct device_manager_get_driver_request request = {.header.op = DEVICE_MANAGER_OP_GET_DRIVER, .driver_id = id};
	size_t size = 0u;
	if (!call(manager, &request, sizeof(request), buffer.bytes, sizeof(buffer.bytes), &size)) return false;
	struct device_manager_get_driver_response* response = (void*)buffer.bytes;
	if (size < sizeof(*response) || response->status > DEVICE_MANAGER_STATUS_FAILED ||
			response->executable_size > sizeof(buffer.bytes) - sizeof(*response) ||
			size != sizeof(*response) + response->executable_size ||
			(response->status == DEVICE_MANAGER_STATUS_OK && !valid_name(response->name, sizeof(response->name)))) {
		fputs("devctl: invalid driver information response\n", stderr);
		return false;
	}
	if (!result_ok(response->status)) return false;
	printf("Name:              %s\nID:                @%" PRIu64 ":%" PRIu64 "\nExecutable:        ",
			response->name,
			id.catalog_generation,
			id.index);
	(void)fwrite(response->executable, 1u, response->executable_size, stdout);
	fputs("\nRoot capabilities: ", stdout);
	devctl_print_root_capabilities(stdout, response->root_capabilities);
	putchar('\n');
	return true;
}

static bool device_command(cap_id_t manager, const char* operation, const char* selector, const char* driver_selector) {
	uint64_t id;
	cap_id_t device = CAP_ID_INVALID;
	struct device_manager_driver_id driver = {0};
	struct device_manager_device_info_response info;
	bool select = strcmp(operation, "select") == 0;
	bool show = strcmp(operation, "show") == 0;
	if (!resolve_device(manager, selector, &id) || (select && !resolve_driver(manager, driver_selector, &driver)) ||
			!acquire_device(manager, id, !show, &device))
		return false;
	bool ok = device_info(device, id, &info);
	if (!ok) goto done;
	if (selector[0] != '@') {
		const char* requested_name = strncmp(selector, "name:", 5u) == 0 ? selector + 5 : selector;
		if (strcmp(info.name, requested_name) != 0) {
			fputs("devctl: device changed during lookup; retry\n", stderr);
			ok = false;
			goto done;
		}
	}
	if (show) {
		printf("Name:     %s\nID:       @%" PRIu64 "\nParent:   @%" PRIu64 "\nState:    ",
				info.name[0] ? info.name : "-",
				info.id,
				info.parent_id);
		devctl_print_binding(stdout, info.binding_state, color_output);
		printf("\nProcess:  %" PRIu64 "\nRestarts: %u\nDriver:   ", info.process_id, (unsigned)info.restart_count);
		if (info.driver_id.catalog_generation == 0u) puts("-");
		else {
			char selected[DRIVER_NAME_MAX + 1u];
			if (driver_name(manager, info.driver_id, selected)) printf("%s ", selected);
			printf("@%" PRIu64 ":%" PRIu64 "\n", info.driver_id.catalog_generation, info.driver_id.index);
		}
		goto done;
	}
	struct device_manager_device_action_response response = {0};
	size_t size = 0u;
	if (select) {
		struct device_manager_device_select_driver_request request = {
			.header.op = DEVICE_MANAGER_DEVICE_OP_SELECT_DRIVER,
			.binding_generation = info.binding_generation,
			.driver_id = driver,
		};
		ok = call(device, &request, sizeof(request), &response, sizeof(response), &size);
	}
	else {
		struct device_manager_device_skip_driver_request request = {
			.header.op = strcmp(operation, "skip") == 0 ? DEVICE_MANAGER_DEVICE_OP_SKIP_DRIVER
			                                            : DEVICE_MANAGER_DEVICE_OP_RESTART_DRIVER,
			.binding_generation = info.binding_generation,
		};
		ok = call(device, &request, sizeof(request), &response, sizeof(response), &size);
	}
	if (!ok) goto done;
	if (size != sizeof(response) || response.reserved != 0u || response.status > DEVICE_MANAGER_STATUS_FAILED) {
		fputs("devctl: invalid action response\n", stderr);
		ok = false;
		goto done;
	}
	ok = result_ok(response.status);
	if (ok) puts("Request accepted.");
done:
	(void)cap_drop(device);
	return ok;
}

int main(int argc, char** argv) {
	color_output = true;
	for (int i = 1; i < argc;) {
		if (strcmp(argv[i], "--no-color") != 0) {
			i++;
			continue;
		}
		color_output = false;
		for (int j = i; j + 1 < argc; j++) argv[j] = argv[j + 1];
		argc--;
	}
	argv[argc] = NULL;
	if (argc == 2 && strcmp(argv[1], "--help") == 0) {
		usage();
		return 0;
	}
	bool device = argc >= 3 && strcmp(argv[1], "device") == 0;
	bool driver = argc >= 3 && strcmp(argv[1], "driver") == 0;
	bool list = (device || driver) && strcmp(argv[2], "list") == 0 && argc == 3;
	bool show = (device || driver) && strcmp(argv[2], "show") == 0 && argc == 4;
	bool action = device && argc == 4 && (strcmp(argv[2], "restart") == 0 || strcmp(argv[2], "skip") == 0);
	bool select = device && argc == 5 && strcmp(argv[2], "select") == 0;
	if (!list && !show && !action && !select) {
		usage();
		return 2;
	}
	cap_id_t manager = CAP_ID_INVALID;
	cap_id_t context = CAP_ID_INVALID;
	if (!open_manager(&manager, &context)) return 1;
	bool ok;
	if (device && list) ok = devices(manager, NULL, NULL);
	else if (driver && list) ok = drivers(manager, NULL, NULL);
	else if (driver) {
		struct device_manager_driver_id id;
		ok = resolve_driver(manager, argv[3], &id) && show_driver(manager, id);
	}
	else ok = device_command(manager, argv[2], argv[3], select ? argv[4] : NULL);
	(void)cap_drop(manager);
	(void)cap_drop(context);
	return ok ? 0 : 1;
}
