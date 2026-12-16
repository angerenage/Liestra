#include <string.h>

#include <system/capability.h>
#include <runtime/identity_manager.h>

#include <criterion/criterion.h>

static unsigned calls;
static char sent_path[IDENTITY_CONFIG_PATH_MAX + 1u];

syscall_result_t cap_call_syscall(
		cap_id_t cap, const void* request, size_t size, void* response, size_t response_capacity) {
	cr_assert_eq(cap, 7u);
	cr_assert_eq(size, sizeof(struct identity_reload_request));
	cr_assert_null(response);
	cr_assert_eq(response_capacity, 0u);
	const struct identity_reload_request* reload = request;
	cr_assert_eq(reload->header.op, IDENTITY_OP_RELOAD);
	memcpy(sent_path, reload->path, sizeof(sent_path));
	calls++;
	return (syscall_result_t){.status = SYSCALL_STATUS_OK, .value = 0u};
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	(void)source;
	(void)target;
	(void)rights;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	(void)cap;
	(void)rights;
	return SYSCALL_STATUS_OK;
}

Test(identity_manager_client, sends_reload_path) {
	cr_assert_eq(identity_reload(7u, "system/identities.yaml"), SYSCALL_STATUS_OK);
	cr_assert_str_eq(sent_path, "system/identities.yaml");
	cr_assert_eq(calls, 1u);
}

Test(identity_manager_client, rejects_empty_paths_without_calling_server) {
	cr_assert_eq(identity_reload(7u, NULL), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(identity_reload(7u, ""), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(calls, 0u);
}
