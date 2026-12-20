#include "auth.h"

#include <runtime/identity_manager.h>
#include <runtime/session_manager.h>

static syscall_status_t discard_password(const struct login_tty* tty) {
	uint8_t password[SESSION_PASSWORD_MAX] = {0};
	size_t size = 0u;
	syscall_status_t status = login_tty_read_password(tty, password, sizeof(password), &size);
	login_wipe(password, sizeof(password));
	return status;
}

syscall_status_t login_attempt(struct login_frontend* frontend, cap_id_t identities, cap_id_t manager,
		cap_id_t frontend_cap, bool rejected, struct session_open_response* session) {
	if (frontend == NULL || session == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;

	uint8_t name[IDENTITY_NAME_MAX + 1u] = {0};
	size_t size = 0u;
	syscall_status_t status = login_tty_read_line(
			&frontend->tty, rejected ? "Login incorrect\nlogin: " : "login: ", true, name, IDENTITY_NAME_MAX, &size);
	if (status != SYSCALL_STATUS_OK && status != SYSCALL_STATUS_DENIED) return status;

	struct identity_user_info user;
	bool found = status == SYSCALL_STATUS_OK && size != 0u &&
	             identity_find_user(identities, (const char*)name, &user) == SYSCALL_STATUS_OK;
	bool prompted = false;
	status = SYSCALL_STATUS_DENIED;

	if (found) {
		__atomic_store_n(&frontend->opening_uid, user.uid, __ATOMIC_RELAXED);
		__atomic_store_n(&frontend->opening_prompted, false, __ATOMIC_RELAXED);
		__atomic_store_n(&frontend->opening, true, __ATOMIC_RELEASE);
		status = session_open(manager, frontend->manager_pid, user.uid, frontend_cap, session);
		__atomic_store_n(&frontend->opening, false, __ATOMIC_RELEASE);
		prompted = __atomic_load_n(&frontend->opening_prompted, __ATOMIC_ACQUIRE);
	}

	if (!prompted) {
		syscall_status_t prompt_status = discard_password(&frontend->tty);
		if (prompt_status != SYSCALL_STATUS_OK) return prompt_status;
		if (status == SYSCALL_STATUS_OK) return SYSCALL_STATUS_FAILED;
	}

	return status;
}
