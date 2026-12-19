#include <string.h>

#include <system/capability.h>
#include <runtime/identity_manager.h>

#include <criterion/criterion.h>

static unsigned calls;
static char sent_path[IDENTITY_CONFIG_PATH_MAX + 1u];
static cap_id_t transferred_authenticator;
static cap_id_t revoked;
static syscall_status_t set_status;

syscall_result_t cap_call_syscall(
		cap_id_t cap, const void* request, size_t size, void* response, size_t response_capacity) {
	cr_assert_eq(cap, 7u);
	const struct identity_request_header* header = request;
	calls++;
	if (header->op == IDENTITY_OP_GET_INFO) {
		cr_assert_eq(size, sizeof(*header));
		cr_assert_eq(response_capacity, sizeof(struct identity_namespace_info));
		*(struct identity_namespace_info*)response =
				(struct identity_namespace_info){.manager_pid = 99u, .environment = 1u};
		return (syscall_result_t){.status = SYSCALL_STATUS_OK, .value = sizeof(struct identity_namespace_info)};
	}
	if (header->op == IDENTITY_OP_SET_AUTHENTICATOR) {
		cr_assert_eq(size, sizeof(struct identity_set_authenticator_request));
		cr_assert_null(response);
		cr_assert_eq(response_capacity, 0u);
		transferred_authenticator = ((const struct identity_set_authenticator_request*)request)->authenticator;
		return (syscall_result_t){.status = set_status};
	}
	cr_assert_eq(size, sizeof(struct identity_reload_request));
	cr_assert_null(response);
	cr_assert_eq(response_capacity, 0u);
	const struct identity_reload_request* reload = request;
	cr_assert_eq(reload->header.op, IDENTITY_OP_RELOAD);
	memcpy(sent_path, reload->path, sizeof(sent_path));
	return (syscall_result_t){.status = SYSCALL_STATUS_OK, .value = 0u};
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(source, 8u);
	cr_assert_eq(target, 99u);
	cr_assert_eq(rights, IDENTITY_AUTHENTICATOR_RIGHTS);
	*out = 42u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	cr_assert_eq(rights, 0u);
	revoked = cap;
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

Test(identity_manager_client, transfers_authenticator_directly_and_can_clear_it) {
	cap_id_t delegated = CAP_ID_INVALID;
	cr_assert_eq(identity_set_authenticator(7u, 8u, &delegated), SYSCALL_STATUS_OK);
	cr_assert_eq(delegated, 42u);
	cr_assert_eq(transferred_authenticator, 42u);
	cr_assert_eq(identity_set_authenticator(7u, CAP_ID_INVALID, NULL), SYSCALL_STATUS_OK);
	cr_assert_eq(transferred_authenticator, CAP_ID_INVALID);
}

Test(identity_manager_client, retracts_authenticator_when_installation_fails) {
	cap_id_t delegated = CAP_ID_INVALID;
	set_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(identity_set_authenticator(7u, 8u, &delegated), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(delegated, CAP_ID_INVALID);
	cr_assert_eq(revoked, 42u);
}
