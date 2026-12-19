#include <string.h>

#include <system/capability.h>
#include <runtime/session_manager.h>

#include <criterion/criterion.h>

static unsigned calls, delegates, revokes;
static syscall_status_t transport = SYSCALL_STATUS_OK;
static size_t result_size;
static struct session_open_response open_response = {101u, 102u, 103u};
static cap_id_t revoked;
static uint32_t last_op;

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(source, 8u);
	cr_assert_eq(target, 10u);
	cr_assert_eq(rights, SESSION_FRONTEND_RIGHTS);
	delegates++;
	*out = 99u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	cr_assert_eq(rights, 0u);
	revokes++;
	revoked = cap;
	return SYSCALL_STATUS_OK;
}

syscall_result_t cap_call_syscall(cap_id_t cap, const void* request, size_t size, void* out, size_t capacity) {
	cr_assert_eq(cap, 7u);
	cr_assert_geq(size, sizeof(struct session_request_header));
	last_op = ((const struct session_request_header*)request)->op;
	calls++;
	if (last_op == SESSION_MANAGER_OP_OPEN) {
		cr_assert_eq(size, sizeof(struct session_open_request));
		const struct session_open_request* req = request;
		cr_assert_eq(req->frontend, 99u);
		cr_assert_eq(req->uid, 1000u);
		cr_assert_eq(capacity, sizeof(open_response));
		memcpy(out, &open_response, sizeof(open_response));
		return (syscall_result_t){.status = transport, .value = result_size ? result_size : sizeof(open_response)};
	}
	if (last_op == SESSION_MANAGER_OP_AUTHENTICATE) {
		cr_assert_eq(size, sizeof(struct session_authenticate_request));
		const struct session_authenticate_request* req = request;
		cr_assert_eq(req->uid, 1000u);
		cr_assert_eq(req->requester, 42u);
	}
	if (last_op == SESSION_MANAGER_OP_LIST_SESSIONS) {
		cr_assert_eq(size, sizeof(struct session_list_request));
		return (syscall_result_t){.status = transport, .value = result_size};
	}
	return (syscall_result_t){.status = transport, .value = result_size};
}

Test(session_client, open_transfers_only_the_frontend_capability) {
	struct session_open_response out;
	cr_assert_eq(session_open(7u, 10u, 1000u, 8u, &out), SYSCALL_STATUS_OK);
	cr_assert_eq(out.session, 101u);
	cr_assert_eq(out.context, 102u);
	cr_assert_eq(out.domain, 103u);
	cr_assert_eq(delegates, 1u);
	cr_assert_eq(calls, 1u);
	cr_assert_eq(revokes, 0u);
}

Test(session_client, failed_open_retracts_frontend_proof) {
	struct session_open_response out;
	transport = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(session_open(7u, 10u, 1000u, 8u, &out), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(out.session, CAP_ID_INVALID);
	cr_assert_eq(revokes, 1u);
	cr_assert_eq(revoked, 99u);
}

Test(session_client, validates_requests_and_response_lengths) {
	struct session_open_response out;
	cr_assert_eq(session_open(7u, 10u, IDENTITY_ID_INVALID, 8u, &out), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(calls, 0u);
	cr_assert_eq(delegates, 0u);
	result_size = 1u;
	cr_assert_eq(session_open(7u, 10u, 1000u, 8u, &out), SYSCALL_STATUS_FAILED);
	cr_assert_eq(revoked, 99u);
	struct session_info records[2];
	size_t returned = 99u;
	cr_assert_eq(session_list(7u, 0u, records, 2u, &returned), SYSCALL_STATUS_FAILED);
	cr_assert_eq(returned, 0u);
	result_size = sizeof(struct session_info);
	cr_assert_eq(session_list(7u, 0u, records, 2u, &returned), SYSCALL_STATUS_OK);
	cr_assert_eq(returned, 1u);
}

Test(session_client, authenticate_sends_uid_and_original_requester) {
	cr_assert_eq(session_authenticate(7u, 1000u, 42u), SYSCALL_STATUS_OK);
	cr_assert_eq(last_op, SESSION_MANAGER_OP_AUTHENTICATE);
	cr_assert_eq(calls, 1u);
	cr_assert_eq(delegates, 0u);
}
