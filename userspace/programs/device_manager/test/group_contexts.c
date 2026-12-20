#include <string.h>

#include <base/startup.h>
#include <base/thread.h>

#include <protocol/loader.h>
#include <runtime/identity_manager.h>
#include <runtime/registry.h>

#include <criterion/criterion.h>

#include "../src/group_context.h"

static bool identity_unavailable;
static unsigned dropped;

cap_id_t context_get_capability(void) {
	return 11u;
}

syscall_status_t cap_drop(cap_id_t cap) {
	cr_assert(cap == 20u || cap == 40u);
	dropped++;
	return SYSCALL_STATUS_OK;
}

struct registry_call_result registry_acquire(
		const struct registry_protocol_query* query, const char* service, struct registry_service_handle* out) {
	(void)query;
	(void)service;
	if (identity_unavailable)
		return (struct registry_call_result){
			.status = REGISTRY_STATUS_NOT_FOUND, .transport_status = SYSCALL_STATUS_OK
		};
	out->capability = 20u;
	return (struct registry_call_result){.status = REGISTRY_STATUS_OK, .transport_status = SYSCALL_STATUS_OK};
}

syscall_status_t identity_get_context(cap_id_t manager, cap_id_t context, struct identity_context_info* out) {
	cr_assert_eq(manager, 20u);
	cr_assert_eq(context, 11u);
	*out = (struct identity_context_info){.gid = 1u};
	return SYSCALL_STATUS_OK;
}

syscall_status_t identity_find_group(cap_id_t manager, const char* name, struct identity_group_info* out) {
	(void)manager;
	if (strcmp(name, "missing") == 0) return SYSCALL_STATUS_UNAVAILABLE;
	if (strcmp(name, "denied") == 0) out->gid = 2u;
	else if (strcmp(name, "available") == 0 || strcmp(name, "input") == 0) out->gid = 3u;
	else out->gid = 1u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t identity_elevate(
		cap_id_t manager, cap_id_t source, identity_gid_t gid, cap_rights_t rights, cap_id_t* out) {
	(void)manager;
	(void)source;
	cr_assert_eq(rights, CONTEXT_DEFAULT_RIGHTS);
	*out = CAP_ID_INVALID;
	if (gid == 2u) return SYSCALL_STATUS_DENIED;
	cr_assert_eq(gid, 3u);
	*out = 40u;
	return SYSCALL_STATUS_OK;
}

Test(device_manager_group_contexts, unavailable_groups_do_not_block_later_available_groups) {
	char groups[][IDENTITY_NAME_MAX + 1u] = {"missing", "denied", "available", "current"};
	struct dm_driver driver = {.context_groups = groups, .context_group_count = 4u};
	cap_id_t caps[] = {99u, 99u, 99u, 99u};
	dm_acquire_group_contexts(&driver, caps);
	cr_assert_eq(caps[0], CAP_ID_INVALID);
	cr_assert_eq(caps[1], CAP_ID_INVALID);
	cr_assert_eq(caps[2], 40u);
	cr_assert_eq(caps[3], 11u);
	dm_release_group_contexts(caps, 4u);
	cr_assert_eq(dropped, 2u); /* manager and elevated grant, not the borrowed current context */
}

Test(device_manager_group_contexts, absent_identity_manager_leaves_all_slots_invalid) {
	char groups[][IDENTITY_NAME_MAX + 1u] = {"available", "current"};
	struct dm_driver driver = {.context_groups = groups, .context_group_count = 2u};
	cap_id_t caps[] = {99u, 99u};
	identity_unavailable = true;
	dm_acquire_group_contexts(&driver, caps);
	cr_assert_eq(caps[0], CAP_ID_INVALID);
	cr_assert_eq(caps[1], CAP_ID_INVALID);
	dm_release_group_contexts(caps, 2u);
	cr_assert_eq(dropped, 0u);
}

Test(device_manager_group_contexts, input_driver_receives_elevated_group_context) {
	char groups[][IDENTITY_NAME_MAX + 1u] = {"input"};
	struct dm_driver driver = {.context_groups = groups, .context_group_count = 1u};
	cap_id_t caps[] = {CAP_ID_INVALID};
	dm_acquire_group_contexts(&driver, caps);
	cr_assert_eq(caps[0], 40u);
	dm_release_group_contexts(caps, 1u);
	cr_assert_eq(dropped, 2u);
}

Test(device_manager_group_contexts, accepts_more_than_sixteen_groups_up_to_the_loader_limits) {
	const size_t fixed = PROCESS_STARTUP_CAP_COUNT + DEVICE_DRIVER_CAPABILITY_COUNT;
	const size_t wire_max = (CAP_MAX_REQUEST_SIZE - sizeof(struct loader_v1_run_request)) /
	                        sizeof(struct loader_v1_capability_argument);
	const size_t startup_max = (THREAD_START_ARG_MAX_SIZE - sizeof(struct process_startup_info)) / sizeof(cap_id_t);
	const size_t limit = (wire_max < startup_max ? wire_max : startup_max) - fixed;
	cr_assert_gt(limit, 16u);
	cr_assert(dm_group_contexts_fit_startup(17u));
	cr_assert(dm_group_contexts_fit_startup(limit));
	cr_assert_not(dm_group_contexts_fit_startup(limit + 1u));
	cr_assert_not(dm_group_contexts_fit_startup(SIZE_MAX));
}
