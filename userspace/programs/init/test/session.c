#include "../src/session.h"

#include <string.h>

#include <protocol/session_manager.h>
#include <system/capability.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <runtime/context_manager.h>
#include <runtime/identity_manager.h>

#include <criterion/criterion.h>

#define HOST_ENVIRONMENT 10u
#define ENVIRONMENT_BRANCH 11u
#define ENVIRONMENT_DOMAIN 12u
#define SESSIONS_DOMAIN 13u
#define MANAGER_CAP 14u
#define ADMIN_CAP 15u
#define SELF_CAP 16u
#define SELF_PID 20u
#define MANAGER_PID 21u
#define ENVIRONMENT_ID 30u

static bool grants[32];
static bool fail_create, fail_revoke, fail_terminate, fail_install, fail_validation, fail_drop_environment_domain;
static unsigned calls[16], call_count;

enum operation { OP_REVOKE_MANAGER = 1u, OP_CLEAR_AUTH, OP_REVOKE_ENVIRONMENT, OP_TERMINATE_DOMAIN };

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(source, HOST_ENVIRONMENT);
	cr_assert_eq(target, SELF_PID);
	cr_assert_eq(rights, ENVIRONMENT_FULL_RIGHTS);
	grants[ENVIRONMENT_BRANCH] = true;
	*out = ENVIRONMENT_BRANCH;
	return SYSCALL_STATUS_OK;
}

syscall_status_t environment_acquire_domain(cap_id_t environment, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(environment, HOST_ENVIRONMENT);
	cr_assert_eq(rights, PROCESS_DOMAIN_FULL_RIGHTS);
	grants[ENVIRONMENT_DOMAIN] = true;
	*out = ENVIRONMENT_DOMAIN;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_create(cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(parent, ENVIRONMENT_DOMAIN);
	if (fail_create) return SYSCALL_STATUS_FAILED;
	grants[SESSIONS_DOMAIN] = true;
	*out = SESSIONS_DOMAIN;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_terminate(cap_id_t domain, uintptr_t code) {
	cr_assert_eq(domain, SESSIONS_DOMAIN);
	cr_assert_eq(code, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	calls[call_count++] = OP_TERMINATE_DOMAIN;
	return fail_terminate ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	cr_assert_eq(rights, 0u);
	cr_assert(cap == MANAGER_CAP || cap == ENVIRONMENT_BRANCH);
	calls[call_count++] = cap == MANAGER_CAP ? OP_REVOKE_MANAGER : OP_REVOKE_ENVIRONMENT;
	if (cap == ENVIRONMENT_BRANCH && fail_revoke) return SYSCALL_STATUS_FAILED;
	grants[cap] = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	cr_assert(cap == ENVIRONMENT_DOMAIN || cap == SESSIONS_DOMAIN);
	if (cap == ENVIRONMENT_DOMAIN && fail_drop_environment_domain) return SYSCALL_STATUS_FAILED;
	grants[cap] = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t cap, bool* valid) {
	*valid = cap < sizeof(grants) / sizeof(*grants) && grants[cap];
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_capability(cap_id_t self, cap_id_t capability, cap_rights_t rights, bool* valid) {
	cr_assert_eq(self, SELF_CAP);
	cr_assert_eq(capability, MANAGER_CAP);
	cr_assert_eq(rights, SESSION_MANAGER_FULL_RIGHTS);
	*valid = grants[MANAGER_CAP] && !fail_validation;
	return SYSCALL_STATUS_OK;
}

syscall_status_t identity_set_authenticator(cap_id_t admin, cap_id_t authenticator, cap_id_t* delegated) {
	cr_assert_eq(admin, ADMIN_CAP);
	if (authenticator == CAP_ID_INVALID) {
		calls[call_count++] = OP_CLEAR_AUTH;
		return SYSCALL_STATUS_OK;
	}
	cr_assert_eq(authenticator, MANAGER_CAP);
	cr_assert_not_null(delegated);
	*delegated = 30u;
	return fail_install ? SYSCALL_STATUS_UNAVAILABLE : SYSCALL_STATUS_OK;
}

static struct init_state new_state(void) {
	memset(grants, 0, sizeof(grants));
	call_count = 0u;
	fail_create = fail_revoke = fail_terminate = fail_install = fail_validation = false;
	fail_drop_environment_domain = false;
	grants[HOST_ENVIRONMENT] = grants[ADMIN_CAP] = true;
	return (struct init_state){.host_environment_cap = HOST_ENVIRONMENT, .identity_admin_cap = ADMIN_CAP};
}

static struct signal_message ready_message(void) {
	return (struct signal_message){.sender = MANAGER_PID, .payload.args = {MANAGER_CAP, ENVIRONMENT_ID, 0u, 0u}};
}

static syscall_status_t accept_ready(struct init_state* init, const struct signal_message* message) {
	return init_session_accept_ready(init, SELF_CAP, MANAGER_PID, ENVIRONMENT_ID, message);
}

Test(init_session, creates_and_cleans_one_generation_in_order) {
	struct init_state init = new_state();
	cr_assert_eq(init_session_prepare(&init, SELF_PID), SYSCALL_STATUS_OK);
	cr_assert_eq(init.session_environment_cap, ENVIRONMENT_BRANCH);
	cr_assert_eq(init.session_domain_cap, SESSIONS_DOMAIN);
	cr_assert_not(grants[ENVIRONMENT_DOMAIN]);

	grants[MANAGER_CAP] = true;
	struct signal_message message = ready_message();
	cr_assert_eq(accept_ready(&init, &message), SYSCALL_STATUS_OK);
	cr_assert_eq(init.session_manager_pid, MANAGER_PID);
	cr_assert_eq(init_session_cleanup(&init), SYSCALL_STATUS_OK);
	cr_assert_eq(init.session_manager_pid, PROCESS_PID_INVALID);
	cr_assert_eq(call_count, 4u);
	cr_assert_eq(calls[0], OP_REVOKE_MANAGER);
	cr_assert_eq(calls[1], OP_CLEAR_AUTH);
	cr_assert_eq(calls[2], OP_REVOKE_ENVIRONMENT);
	cr_assert_eq(calls[3], OP_TERMINATE_DOMAIN);
	cr_assert_eq(init.session_environment_cap, CAP_ID_INVALID);
	cr_assert_eq(init.session_domain_cap, CAP_ID_INVALID);
	cr_assert_eq(init.session_manager_cap, CAP_ID_INVALID);
	cr_assert_not(init.session_authenticator_installed);
}

Test(init_session, rolls_back_environment_if_domain_creation_fails) {
	struct init_state init = new_state();
	fail_create = true;
	cr_assert_eq(init_session_prepare(&init, SELF_PID), SYSCALL_STATUS_FAILED);
	cr_assert_eq(init.session_environment_cap, CAP_ID_INVALID);
	cr_assert_eq(init.session_domain_cap, CAP_ID_INVALID);
	cr_assert_not(grants[ENVIRONMENT_BRANCH]);
}

Test(init_session, failed_cleanup_keeps_authority_for_retry) {
	struct init_state init = new_state();
	cr_assert_eq(init_session_prepare(&init, SELF_PID), SYSCALL_STATUS_OK);
	fail_revoke = true;
	fail_terminate = true;
	cr_assert_eq(init_session_cleanup(&init), SYSCALL_STATUS_FAILED);
	cr_assert_eq(init.session_environment_cap, ENVIRONMENT_BRANCH);
	cr_assert_eq(init.session_domain_cap, SESSIONS_DOMAIN);

	fail_revoke = fail_terminate = false;
	cr_assert_eq(init_session_cleanup(&init), SYSCALL_STATUS_OK);
	cr_assert_eq(init.session_environment_cap, CAP_ID_INVALID);
	cr_assert_eq(init.session_domain_cap, CAP_ID_INVALID);
}

Test(init_session, retries_dropping_the_environment_domain_after_partial_startup) {
	struct init_state init = new_state();
	fail_drop_environment_domain = true;
	cr_assert_eq(init_session_prepare(&init, SELF_PID), SYSCALL_STATUS_FAILED);
	cr_assert_eq(init.session_environment_domain_cap, ENVIRONMENT_DOMAIN);
	cr_assert_eq(init.session_environment_cap, CAP_ID_INVALID);
	cr_assert_eq(init.session_domain_cap, CAP_ID_INVALID);
	cr_assert(grants[ENVIRONMENT_DOMAIN]);

	fail_drop_environment_domain = false;
	cr_assert_eq(init_session_cleanup(&init), SYSCALL_STATUS_OK);
	cr_assert_eq(init.session_environment_domain_cap, CAP_ID_INVALID);
	cr_assert_not(grants[ENVIRONMENT_DOMAIN]);
}

Test(init_session, lost_install_reply_is_cleared_on_cleanup) {
	struct init_state init = new_state();
	cr_assert_eq(init_session_prepare(&init, SELF_PID), SYSCALL_STATUS_OK);
	grants[MANAGER_CAP] = true;
	fail_install = true;
	struct signal_message message = ready_message();
	cr_assert_eq(accept_ready(&init, &message), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert(init.session_authenticator_installed);
	cr_assert_eq(init_session_cleanup(&init), SYSCALL_STATUS_OK);
	cr_assert_eq(calls[0], OP_REVOKE_MANAGER);
	cr_assert_eq(calls[1], OP_CLEAR_AUTH);
}

Test(init_session, rejects_untrusted_or_malformed_ready_signals) {
	struct init_state init = new_state();
	grants[MANAGER_CAP] = true;
	struct signal_message message = ready_message();
	message.sender++;
	cr_assert_eq(accept_ready(&init, &message), SYSCALL_STATUS_DENIED);
	message = ready_message();
	message.payload.args[0] = CAP_ID_INVALID;
	cr_assert_eq(accept_ready(&init, &message), SYSCALL_STATUS_DENIED);
	message = ready_message();
	message.payload.args[1]++;
	cr_assert_eq(accept_ready(&init, &message), SYSCALL_STATUS_DENIED);
	message = ready_message();
	message.payload.args[2] = 1u;
	cr_assert_eq(accept_ready(&init, &message), SYSCALL_STATUS_DENIED);
	message = ready_message();
	message.payload.args[3] = 1u;
	cr_assert_eq(accept_ready(&init, &message), SYSCALL_STATUS_DENIED);
	message = ready_message();
	fail_validation = true;
	cr_assert_eq(accept_ready(&init, &message), SYSCALL_STATUS_DENIED);
	cr_assert_eq(init.session_manager_cap, CAP_ID_INVALID);
	cr_assert_not(init.session_authenticator_installed);
	cr_assert_eq(call_count, 0u);
}

Test(init_session, identity_exit_still_revokes_generation_and_terminates_domain) {
	struct init_state init = new_state();
	cr_assert_eq(init_session_prepare(&init, SELF_PID), SYSCALL_STATUS_OK);
	init.session_manager_cap = MANAGER_CAP;
	init.session_authenticator_installed = true;
	grants[MANAGER_CAP] = true;
	grants[ADMIN_CAP] = false;
	cr_assert_eq(init_session_cleanup(&init), SYSCALL_STATUS_OK);
	cr_assert_eq(calls[0], OP_REVOKE_MANAGER);
	cr_assert_eq(calls[1], OP_REVOKE_ENVIRONMENT);
	cr_assert_eq(calls[2], OP_TERMINATE_DOMAIN);
}
