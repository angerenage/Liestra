#include "../src/identity.h"

#include <runtime/identity_manager.h>

#include <criterion/criterion.h>

static syscall_status_t reload_status;
static unsigned reload_calls;
static syscall_status_t find_status;
static syscall_status_t bind_status;
static unsigned bind_calls;
static const char* expected_group = "root";
static cap_id_t expected_context = 33u;

syscall_status_t identity_reload(cap_id_t admin, const char* path) {
	cr_assert_eq(admin, 44u);
	cr_assert_str_eq(path, "etc/identities.yaml");
	reload_calls++;
	return reload_status;
}

syscall_status_t identity_find_group(cap_id_t manager, const char* name, struct identity_group_info* out) {
	cr_assert_eq(manager, 11u);
	cr_assert_str_eq(name, expected_group);
	if (find_status == SYSCALL_STATUS_OK) out->gid = 42u;
	return find_status;
}

syscall_status_t identity_set_group(cap_id_t binder, cap_id_t context, identity_gid_t gid) {
	cr_assert_eq(binder, 22u);
	cr_assert_eq(context, expected_context);
	cr_assert_eq(gid, 42u);
	bind_calls++;
	return bind_status;
}

Test(init_identity, binds_initial_context_to_configured_root_group) {
	cr_assert_eq(init_bind_root_group(11u, 22u, 33u), SYSCALL_STATUS_OK);
	cr_assert_eq(bind_calls, 1u);
}

Test(init_identity, missing_root_is_not_bound) {
	find_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(init_bind_root_group(11u, 22u, 33u), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(bind_calls, 0u);
}

Test(init_identity, propagates_binding_failure) {
	bind_status = SYSCALL_STATUS_DENIED;
	cr_assert_eq(init_bind_root_group(11u, 22u, 33u), SYSCALL_STATUS_DENIED);
	cr_assert_eq(bind_calls, 1u);
}

Test(init_identity, binds_input_context_to_configured_group) {
	expected_group = "input";
	expected_context = 34u;
	cr_assert_eq(init_bind_input_group(11u, 22u, 34u), SYSCALL_STATUS_OK);
	cr_assert_eq(bind_calls, 1u);
}

Test(init_identity, missing_input_group_is_not_bound) {
	expected_group = "input";
	expected_context = 34u;
	find_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(init_bind_input_group(11u, 22u, 34u), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(bind_calls, 0u);
}

Test(init_identity, reloads_system_identity_configuration) {
	cr_assert_eq(init_reload_system_identities(44u), SYSCALL_STATUS_OK);
	cr_assert_eq(reload_calls, 1u);
}

Test(init_identity, reports_system_reload_failure) {
	reload_status = SYSCALL_STATUS_BAD_ARGUMENT;
	cr_assert_eq(init_reload_system_identities(44u), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(reload_calls, 1u);
}

Test(init_identity, binds_device_admin_group) {
	expected_group = "device-admin";
	cr_assert_eq(init_bind_device_admin(11u, 22u, 33u), SYSCALL_STATUS_OK);
	cr_assert_eq(bind_calls, 1u);
}

Test(init_identity, missing_device_admin_group_is_not_bound) {
	expected_group = "device-admin";
	find_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(init_bind_device_admin(11u, 22u, 33u), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(bind_calls, 0u);
}
