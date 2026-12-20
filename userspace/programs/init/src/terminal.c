#include "terminal.h"

#include <system/capability.h>
#include <system/process.h>

#include <terminal/startup.h>

syscall_status_t init_terminal_accept_ready(
		struct init_state* init, cap_id_t self, process_id_t child, const struct signal_message* message) {
	if (init == NULL || self == CAP_ID_INVALID || child == PROCESS_PID_INVALID || message == NULL ||
			init->terminal_cap != CAP_ID_INVALID || init->terminal_pid != PROCESS_PID_INVALID)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	if (message->sender != child || message->payload.args[0] == CAP_ID_INVALID || message->payload.args[1] != 0u ||
			message->payload.args[2] != 0u || message->payload.args[3] != 0u)
		return SYSCALL_STATUS_DENIED;

	bool valid = false;
	syscall_status_t status = process_validate_delegated_capability(
			self, message->payload.args[0], TERMINAL_BOOTSTRAP_RIGHTS, child, CAP_ID_INVALID, &valid);
	if (status != SYSCALL_STATUS_OK || !valid) return SYSCALL_STATUS_DENIED;
	init->terminal_cap = message->payload.args[0];
	init->terminal_pid = child;
	return SYSCALL_STATUS_OK;
}

syscall_status_t init_terminal_cleanup(struct init_state* init) {
	if (init == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	if (init->terminal_cap != CAP_ID_INVALID && cap_revoke(init->terminal_cap, 0u) != SYSCALL_STATUS_OK) {
		bool valid = true;
		if (cap_valid(init->terminal_cap, &valid) != SYSCALL_STATUS_OK || valid) return SYSCALL_STATUS_FAILED;
	}
	init->terminal_cap = CAP_ID_INVALID;
	init->terminal_pid = PROCESS_PID_INVALID;
	return SYSCALL_STATUS_OK;
}
