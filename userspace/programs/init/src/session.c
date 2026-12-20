#include "session.h"

#include <protocol/session_manager.h>
#include <system/capability.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <runtime/context_manager.h>
#include <runtime/identity_manager.h>

static bool revoke_owned(cap_id_t* capability) {
	if (*capability == CAP_ID_INVALID) return true;
	if (cap_revoke(*capability, 0u) != SYSCALL_STATUS_OK) {
		bool valid = true;
		if (cap_valid(*capability, &valid) != SYSCALL_STATUS_OK || valid) return false;
	}
	*capability = CAP_ID_INVALID;
	return true;
}

static bool drop_owned(cap_id_t* capability) {
	if (*capability == CAP_ID_INVALID) return true;
	if (cap_drop(*capability) != SYSCALL_STATUS_OK) {
		bool valid = true;
		if (cap_valid(*capability, &valid) != SYSCALL_STATUS_OK || valid) return false;
	}
	*capability = CAP_ID_INVALID;
	return true;
}

static bool clear_authenticator(struct init_state* init) {
	if (!init->session_authenticator_installed) return true;
	if (init->identity_admin_cap != CAP_ID_INVALID) {
		bool valid = false;
		if (cap_valid(init->identity_admin_cap, &valid) != SYSCALL_STATUS_OK) return false;
		if (valid && identity_set_authenticator(init->identity_admin_cap, CAP_ID_INVALID, NULL) != SYSCALL_STATUS_OK)
			return false;
	}
	init->session_authenticator_installed = false;
	return true;
}

static bool terminate_sessions_domain(cap_id_t* domain) {
	if (*domain == CAP_ID_INVALID) return true;
	if (process_domain_terminate(*domain, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED) != SYSCALL_STATUS_OK) return false;
	return drop_owned(domain);
}

syscall_status_t init_session_prepare(struct init_state* init, process_id_t self) {
	if (init == NULL || self == PROCESS_PID_INVALID || init->host_environment_cap == CAP_ID_INVALID ||
			init->session_environment_cap != CAP_ID_INVALID || init->session_environment_domain_cap != CAP_ID_INVALID ||
			init->session_domain_cap != CAP_ID_INVALID || init->session_manager_cap != CAP_ID_INVALID ||
			init->session_authenticator_installed)
		return SYSCALL_STATUS_BAD_ARGUMENT;

	syscall_status_t status =
			cap_delegate(init->host_environment_cap, self, ENVIRONMENT_FULL_RIGHTS, &init->session_environment_cap);
	if (status != SYSCALL_STATUS_OK) return status;

	status = environment_acquire_domain(
			init->host_environment_cap, PROCESS_DOMAIN_FULL_RIGHTS, &init->session_environment_domain_cap);
	if (status == SYSCALL_STATUS_OK)
		status = process_domain_create(init->session_environment_domain_cap, &init->session_domain_cap);
	if (!drop_owned(&init->session_environment_domain_cap)) status = SYSCALL_STATUS_FAILED;
	if (status != SYSCALL_STATUS_OK && init_session_cleanup(init) != SYSCALL_STATUS_OK) return SYSCALL_STATUS_FAILED;
	return status;
}

syscall_status_t init_session_accept_ready(struct init_state* init, cap_id_t self, process_id_t child,
		environment_id_t environment, const struct signal_message* message) {
	if (init == NULL || self == CAP_ID_INVALID || child == PROCESS_PID_INVALID ||
			environment == ENVIRONMENT_ID_INVALID || message == NULL || init->identity_admin_cap == CAP_ID_INVALID ||
			init->session_manager_cap != CAP_ID_INVALID || init->session_authenticator_installed)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	if (message->sender != child || message->payload.args[0] == CAP_ID_INVALID ||
			message->payload.args[1] != environment || message->payload.args[2] != 0u || message->payload.args[3] != 0u)
		return SYSCALL_STATUS_DENIED;

	bool valid = false;
	syscall_status_t status =
			process_validate_capability(self, message->payload.args[0], SESSION_MANAGER_FULL_RIGHTS, &valid);
	if (status != SYSCALL_STATUS_OK || !valid) return SYSCALL_STATUS_DENIED;
	init->session_manager_cap = message->payload.args[0];
	init->session_manager_pid = child;

	init->session_authenticator_installed = true;
	cap_id_t delegated = CAP_ID_INVALID;
	return identity_set_authenticator(init->identity_admin_cap, init->session_manager_cap, &delegated);
}

syscall_status_t init_session_cleanup(struct init_state* init) {
	if (init == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;

	bool complete = revoke_owned(&init->session_manager_cap);
	if (init->session_manager_cap == CAP_ID_INVALID) init->session_manager_pid = PROCESS_PID_INVALID;
	if (!clear_authenticator(init)) complete = false;
	if (!revoke_owned(&init->session_environment_cap)) complete = false;
	if (!terminate_sessions_domain(&init->session_domain_cap)) complete = false;
	if (!drop_owned(&init->session_environment_domain_cap)) complete = false;
	return complete ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED;
}
