#include <system/capability.h>
#include <runtime/session_manager.h>

static syscall_status_t fixed_call(cap_id_t cap, const void* req, size_t size, void* out, size_t capacity) {
	if (cap == CAP_ID_INVALID || (capacity != 0u && out == NULL)) return SYSCALL_STATUS_BAD_ARGUMENT;
	syscall_result_t result = cap_call_syscall(cap, req, size, out, capacity);
	if (result.status != SYSCALL_STATUS_OK) return result.status;
	return result.value == capacity ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED;
}

syscall_status_t session_open(cap_id_t manager, process_id_t manager_pid, identity_uid_t uid, cap_id_t frontend,
		struct session_open_response* out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = (struct session_open_response){0};

	if (manager == CAP_ID_INVALID || manager_pid == PROCESS_PID_INVALID || uid == IDENTITY_ID_INVALID ||
			frontend == CAP_ID_INVALID)
		return SYSCALL_STATUS_BAD_ARGUMENT;

	struct session_open_request req = {.header = {.op = SESSION_MANAGER_OP_OPEN}, .uid = uid};
	syscall_status_t status = cap_delegate(frontend, manager_pid, SESSION_FRONTEND_RIGHTS, &req.frontend);
	if (status != SYSCALL_STATUS_OK) return status;

	struct session_open_response response = {0};
	status = fixed_call(manager, &req, sizeof(req), &response, sizeof(response));
	if (status != SYSCALL_STATUS_OK) {
		(void)cap_revoke(req.frontend, 0u);
		return status;
	}

	if (response.session == CAP_ID_INVALID || response.context == CAP_ID_INVALID || response.domain == CAP_ID_INVALID) {
		(void)cap_revoke(req.frontend, 0u);
		if (response.session != CAP_ID_INVALID) (void)cap_revoke(response.session, 0u);
		if (response.context != CAP_ID_INVALID) (void)cap_revoke(response.context, 0u);
		if (response.domain != CAP_ID_INVALID) (void)cap_revoke(response.domain, 0u);
		return SYSCALL_STATUS_FAILED;
	}

	*out = response;
	return SYSCALL_STATUS_OK;
}

syscall_status_t session_list(
		cap_id_t manager, size_t offset, struct session_info* out, size_t capacity, size_t* returned) {
	if (returned == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*returned = 0u;

	if (manager == CAP_ID_INVALID || capacity > CAP_MAX_RESPONSE_SIZE / sizeof(*out) || (capacity && out == NULL))
		return SYSCALL_STATUS_BAD_ARGUMENT;

	const struct session_list_request req = {
		.header = {.op = SESSION_MANAGER_OP_LIST_SESSIONS}, .offset = offset, .capacity = capacity
	};
	syscall_result_t result = cap_call_syscall(manager, &req, sizeof(req), out, capacity * sizeof(*out));
	if (result.status != SYSCALL_STATUS_OK) return result.status;
	if (result.value > capacity * sizeof(*out) || result.value % sizeof(*out)) return SYSCALL_STATUS_FAILED;
	*returned = result.value / sizeof(*out);
	return SYSCALL_STATUS_OK;
}

syscall_status_t session_authenticate(cap_id_t manager, identity_uid_t uid, process_id_t requester) {
	if (uid == IDENTITY_ID_INVALID || requester == PROCESS_PID_INVALID) return SYSCALL_STATUS_BAD_ARGUMENT;
	const struct session_authenticate_request req = {
		.header = {.op = SESSION_MANAGER_OP_AUTHENTICATE}, .uid = uid, .requester = requester
	};
	return fixed_call(manager, &req, sizeof(req), NULL, 0u);
}

syscall_status_t session_get_info(cap_id_t session, struct session_info* out) {
	const struct session_request_header req = {.op = SESSION_OP_GET_INFO};
	return fixed_call(session, &req, sizeof(req), out, sizeof(*out));
}

syscall_status_t session_close(cap_id_t session) {
	const struct session_request_header req = {.op = SESSION_OP_CLOSE};
	return fixed_call(session, &req, sizeof(req), NULL, 0u);
}
