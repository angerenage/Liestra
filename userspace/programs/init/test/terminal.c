#include "../src/terminal.h"

#include <system/capability.h>
#include <system/process.h>

#include <criterion/criterion.h>
#include <terminal/startup.h>

#define SELF 10u
#define CHILD 11u
#define TERMINAL 12u

static bool grant_valid, validation_fails, revoke_fails, validity_fails;
static unsigned validation_count, revoke_count;

syscall_status_t process_validate_delegated_capability(
		cap_id_t self, cap_id_t cap, cap_rights_t rights, process_id_t delegator, cap_id_t provider, bool* valid) {
	cr_assert_eq(self, SELF);
	cr_assert_eq(cap, TERMINAL);
	cr_assert_eq(rights, TERMINAL_BOOTSTRAP_RIGHTS);
	cr_assert_eq(delegator, CHILD);
	cr_assert_eq(provider, CAP_ID_INVALID);
	validation_count++;
	*valid = grant_valid;
	return validation_fails ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	cr_assert_eq(cap, TERMINAL);
	cr_assert_eq(rights, 0u);
	revoke_count++;
	if (revoke_fails || !grant_valid) return SYSCALL_STATUS_FAILED;
	grant_valid = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t cap, bool* valid) {
	cr_assert_eq(cap, TERMINAL);
	*valid = grant_valid;
	return validity_fails ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

static void reset(void) {
	grant_valid = true;
	validation_fails = revoke_fails = validity_fails = false;
	validation_count = revoke_count = 0u;
}

static struct signal_message ready_message(void) {
	return (struct signal_message){.sender = CHILD, .payload.args = {TERMINAL, 0u, 0u, 0u}};
}

Test(init_terminal, accepts_directly_delegated_terminal, .init = reset) {
	struct init_state init = {0};
	struct signal_message message = ready_message();
	cr_assert_eq(init_terminal_accept_ready(&init, SELF, CHILD, &message), SYSCALL_STATUS_OK);
	cr_assert_eq(init.terminal_cap, TERMINAL);
	cr_assert_eq(init.terminal_pid, CHILD);
	cr_assert_eq(validation_count, 1u);
	cr_assert_eq(init_terminal_accept_ready(&init, SELF, CHILD, &message), SYSCALL_STATUS_BAD_ARGUMENT);
}

Test(init_terminal, rejects_malformed_or_untrusted_ready, .init = reset) {
	struct init_state init = {0};
	struct signal_message message = ready_message();
	message.sender++;
	cr_assert_eq(init_terminal_accept_ready(&init, SELF, CHILD, &message), SYSCALL_STATUS_DENIED);
	message = ready_message();
	message.payload.args[0] = CAP_ID_INVALID;
	cr_assert_eq(init_terminal_accept_ready(&init, SELF, CHILD, &message), SYSCALL_STATUS_DENIED);
	for (size_t i = 1u; i < 4u; i++) {
		message = ready_message();
		message.payload.args[i] = 1u;
		cr_assert_eq(init_terminal_accept_ready(&init, SELF, CHILD, &message), SYSCALL_STATUS_DENIED);
	}
	cr_assert_eq(validation_count, 0u);
	message = ready_message();
	grant_valid = false;
	cr_assert_eq(init_terminal_accept_ready(&init, SELF, CHILD, &message), SYSCALL_STATUS_DENIED);
	grant_valid = true;
	validation_fails = true;
	cr_assert_eq(init_terminal_accept_ready(&init, SELF, CHILD, &message), SYSCALL_STATUS_DENIED);
	cr_assert_eq(init.terminal_cap, CAP_ID_INVALID);
	cr_assert_eq(init.terminal_pid, PROCESS_PID_INVALID);
}

Test(init_terminal, cleanup_revokes_grant_and_allows_restart, .init = reset) {
	struct init_state init = {.terminal_cap = TERMINAL, .terminal_pid = CHILD};
	cr_assert_eq(init_terminal_cleanup(&init), SYSCALL_STATUS_OK);
	cr_assert_eq(revoke_count, 1u);
	cr_assert_eq(init.terminal_cap, CAP_ID_INVALID);
	cr_assert_eq(init.terminal_pid, PROCESS_PID_INVALID);
	grant_valid = true;
	struct signal_message message = ready_message();
	cr_assert_eq(init_terminal_accept_ready(&init, SELF, CHILD, &message), SYSCALL_STATUS_OK);
}

Test(init_terminal, cleanup_handles_revoked_grant_and_retries_failures, .init = reset) {
	struct init_state init = {.terminal_cap = TERMINAL, .terminal_pid = CHILD};
	revoke_fails = true;
	cr_assert_eq(init_terminal_cleanup(&init), SYSCALL_STATUS_FAILED);
	cr_assert_eq(init.terminal_cap, TERMINAL);
	cr_assert_eq(init.terminal_pid, CHILD);
	grant_valid = false;
	validity_fails = true;
	cr_assert_eq(init_terminal_cleanup(&init), SYSCALL_STATUS_FAILED);
	validity_fails = false;
	cr_assert_eq(init_terminal_cleanup(&init), SYSCALL_STATUS_OK);
	cr_assert_eq(init.terminal_cap, CAP_ID_INVALID);
	cr_assert_eq(init.terminal_pid, PROCESS_PID_INVALID);
}
