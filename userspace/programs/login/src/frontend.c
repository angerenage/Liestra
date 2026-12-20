#include "frontend.h"

#include <string.h>

#include <system/channel.h>

void login_frontend_dispatch(struct login_frontend* frontend, const struct cap_request* call, const void* data) {
	if (frontend == NULL || call == NULL) return;

	if (call->caller != frontend->manager_pid || call->object_id != LOGIN_FRONTEND_OBJECT_ID ||
			(call->rights & CAP_CALL) == 0u) {
		(void)channel_reply(call->call_id, NULL, 0u, SYSCALL_STATUS_DENIED);
		return;
	}
	if (data == NULL || call->request_size != sizeof(struct session_frontend_request) ||
			call->response_capacity < sizeof(struct session_frontend_response)) {
		(void)channel_reply(call->call_id, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	struct session_frontend_request request;
	memcpy(&request, data, sizeof(request));

	bool opening = __atomic_load_n(&frontend->opening, __ATOMIC_ACQUIRE);

	identity_uid_t opening_uid = __atomic_load_n(&frontend->opening_uid, __ATOMIC_RELAXED);
	if (request.uid == IDENTITY_ID_INVALID || request.requester == PROCESS_PID_INVALID ||
			(request.purpose != SESSION_FRONTEND_OPEN && request.purpose != SESSION_FRONTEND_AUTHENTICATE) ||
			(request.purpose == SESSION_FRONTEND_OPEN &&
					(!opening || request.uid != opening_uid || request.requester != frontend->login_pid))) {
		(void)channel_reply(call->call_id, NULL, 0u, SYSCALL_STATUS_DENIED);
		return;
	}

	if (request.purpose == SESSION_FRONTEND_OPEN) __atomic_store_n(&frontend->opening_prompted, true, __ATOMIC_RELEASE);

	struct session_frontend_response response = {0};
	size_t size = 0u;
	syscall_status_t status = login_tty_read_password(&frontend->tty, response.secret, sizeof(response.secret), &size);
	if (status == SYSCALL_STATUS_OK) {
		response.length = (uint32_t)size;
		(void)channel_reply(call->call_id, &response, sizeof(response), SYSCALL_STATUS_OK);
	}
	else {
		if (status != SYSCALL_STATUS_UNAVAILABLE && status != SYSCALL_STATUS_DENIED) status = SYSCALL_STATUS_FAILED;
		(void)channel_reply(call->call_id, NULL, 0u, status);
	}

	login_wipe(&response, sizeof(response));
}
