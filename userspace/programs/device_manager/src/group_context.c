#include "group_context.h"

#include <base/startup.h>
#include <base/thread.h>

#include <protocol/loader.h>
#include <system/capability.h>
#include <runtime/context.h>
#include <runtime/identity_manager.h>
#include <runtime/registry.h>

bool dm_group_contexts_fit_startup(size_t count) {
	const size_t fixed = PROCESS_STARTUP_CAP_COUNT + DEVICE_DRIVER_CAPABILITY_COUNT;
	const size_t wire_max = (CAP_MAX_REQUEST_SIZE - sizeof(struct loader_v1_run_request)) /
	                        sizeof(struct loader_v1_capability_argument);
	const size_t startup_max = (THREAD_START_ARG_MAX_SIZE - sizeof(struct process_startup_info)) / sizeof(cap_id_t);
	return fixed <= wire_max && fixed <= startup_max && count <= wire_max - fixed && count <= startup_max - fixed;
}

void dm_acquire_group_contexts(const struct dm_driver* driver, cap_id_t group_caps[]) {
	for (size_t i = 0u; i < driver->context_group_count; i++) group_caps[i] = CAP_ID_INVALID;
	if (driver->context_group_count == 0u) return;

	const struct registry_protocol_query query = {
		.namespace_path = IDENTITY_MANAGER_NAMESPACE,
		.protocol = IDENTITY_MANAGER_PROTOCOL_NAME,
		.major = 1u,
	};
	struct registry_service_handle manager = {.capability = CAP_ID_INVALID};
	struct registry_call_result acquired = registry_acquire(&query, IDENTITY_MANAGER_SERVICE_NAME, &manager);
	if (acquired.transport_status != SYSCALL_STATUS_OK || acquired.status != REGISTRY_STATUS_OK) return;

	struct identity_context_info current;
	cap_id_t source = context_get_capability();
	if (identity_get_context(manager.capability, source, &current) == SYSCALL_STATUS_OK) {
		for (size_t i = 0u; i < driver->context_group_count; i++) {
			struct identity_group_info group;
			if (identity_find_group(manager.capability, driver->context_groups[i], &group) != SYSCALL_STATUS_OK)
				continue;

			if (current.gid == group.gid) group_caps[i] = source;
			else (void)identity_elevate(manager.capability, source, group.gid, CONTEXT_DEFAULT_RIGHTS, &group_caps[i]);
		}
	}

	(void)cap_drop(manager.capability);
}

void dm_release_group_contexts(cap_id_t group_caps[], size_t count) {
	cap_id_t source = context_get_capability();
	for (size_t i = 0u; i < count; i++) {
		if (group_caps[i] != CAP_ID_INVALID && group_caps[i] != source) (void)cap_drop(group_caps[i]);
		group_caps[i] = CAP_ID_INVALID;
	}
}
