#include "identity.h"

#include <runtime/identity_manager.h>

#include <criterion/criterion.h>

static syscall_status_t find_status, bind_status;
static unsigned bind_calls;

syscall_status_t identity_find_group(cap_id_t manager, const char* name, struct identity_group_info* out) {
	cr_assert_eq(manager, 11u);
	cr_assert_str_eq(name, "mount");
	if (find_status == SYSCALL_STATUS_OK) out->gid = 42u;
	return find_status;
}

syscall_status_t identity_set_group(cap_id_t binder, cap_id_t context, identity_gid_t gid) {
	cr_assert_eq(binder, 22u);
	cr_assert_eq(context, 33u);
	cr_assert_eq(gid, 42u);
	bind_calls++;
	return bind_status;
}

Test(vfs_identity, binds_the_mount_group_to_its_context) {
	cr_assert_eq(vfs_bind_mount_group(11u, 22u, 33u), SYSCALL_STATUS_OK);
	cr_assert_eq(bind_calls, 1u);
}

Test(vfs_identity, missing_group_is_not_bound) {
	find_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(vfs_bind_mount_group(11u, 22u, 33u), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(bind_calls, 0u);
}

Test(vfs_identity, binding_failure_is_reported) {
	bind_status = SYSCALL_STATUS_DENIED;
	cr_assert_eq(vfs_bind_mount_group(11u, 22u, 33u), SYSCALL_STATUS_DENIED);
	cr_assert_eq(bind_calls, 1u);
}
