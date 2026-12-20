#include "frontend.h"

#include <string.h>

#include <system/channel.h>

#include <criterion/criterion.h>

#define MANAGER 20u
#define LOGIN 21u
#define OTHER 22u

static unsigned prompts, wipes;
static syscall_status_t sent_status;
static struct session_frontend_response sent;
static size_t sent_size;
static syscall_status_t prompt_status;

syscall_status_t login_tty_read_password(
		const struct login_tty* tty, uint8_t* buffer, size_t capacity, size_t* out_size) {
	(void)tty;
	cr_assert_geq(capacity, 6u);
	prompts++;
	memcpy(buffer, "secret", 6u);
	*out_size = 6u;
	return prompt_status;
}

void login_wipe(void* data, size_t size) {
	memset(data, 0, size);
	wipes++;
}

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	cr_assert_eq(call, 1u);
	sent_status = status;
	sent_size = size;
	if (size != 0u) {
		cr_assert_eq(size, sizeof(sent));
		memcpy(&sent, data, size);
	}
	return SYSCALL_STATUS_OK;
}

static void reset(void) {
	prompts = wipes = 0u;
	sent_status = SYSCALL_STATUS_FAILED;
	sent_size = 0u;
	prompt_status = SYSCALL_STATUS_OK;
	memset(&sent, 0, sizeof(sent));
}

static void dispatch(struct login_frontend* frontend, process_id_t caller, struct session_frontend_request* request) {
	struct cap_request call = {
		.call_id = 1u,
		.caller = caller,
		.object_id = LOGIN_FRONTEND_OBJECT_ID,
		.rights = CAP_CALL,
		.request_size = sizeof(*request),
		.response_capacity = sizeof(sent)
	};
	login_frontend_dispatch(frontend, &call, request);
}

Test(login_frontend, only_manager_can_request_a_password, .init = reset) {
	struct login_frontend frontend = {
		.manager_pid = MANAGER, .login_pid = LOGIN, .opening = true, .opening_uid = 1000u
	};
	struct session_frontend_request request = {.purpose = SESSION_FRONTEND_OPEN, .uid = 1000u, .requester = LOGIN};
	dispatch(&frontend, OTHER, &request);
	cr_assert_eq(sent_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(prompts, 0u);
	cr_assert_not(frontend.opening_prompted);
	request.requester = OTHER;
	dispatch(&frontend, MANAGER, &request);
	cr_assert_eq(sent_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(prompts, 0u);
	request.requester = LOGIN;
	dispatch(&frontend, MANAGER, &request);
	cr_assert_eq(sent_status, SYSCALL_STATUS_OK);
	cr_assert_eq(sent.length, 6u);
	cr_assert_arr_eq(sent.secret, "secret", 6u);
	cr_assert_eq(prompts, 1u);
	cr_assert_eq(wipes, 1u);
	cr_assert(frontend.opening_prompted);
}

Test(login_frontend, elevation_and_cancelled_prompts_are_handled, .init = reset) {
	struct login_frontend frontend = {.manager_pid = MANAGER, .login_pid = LOGIN};
	struct session_frontend_request request = {
		.purpose = SESSION_FRONTEND_AUTHENTICATE, .uid = 1000u, .requester = OTHER
	};
	prompt_status = SYSCALL_STATUS_UNAVAILABLE;
	dispatch(&frontend, MANAGER, &request);
	cr_assert_eq(sent_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(sent_size, 0u);
	cr_assert_eq(wipes, 1u);
	cr_assert_not(frontend.opening_prompted);
	request.purpose = 99u;
	dispatch(&frontend, MANAGER, &request);
	cr_assert_eq(sent_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(prompts, 1u);
}
