#include "tty.h"

#include <string.h>

#include <protocol/tty_session.h>
#include <runtime/stream.h>
#include <runtime/tty_session.h>

#include <criterion/criterion.h>

#define OWNER 10u
#define TTY_PID 11u
#define LEASE 12u

static const uint8_t* input;
static size_t input_size, input_offset;
static char output[128];
static size_t output_size;
static unsigned acquired, released, dropped, unavailable_acquisitions, sleeps;
static bool fail_attributes;
static struct tty_attributes applied;

syscall_status_t tty_session_acquire_exclusive(cap_id_t owner, process_id_t pid, cap_id_t* lease) {
	cr_assert_eq(owner, OWNER);
	cr_assert_eq(pid, TTY_PID);
	acquired++;
	if (unavailable_acquisitions != 0u) {
		unavailable_acquisitions--;
		return SYSCALL_STATUS_UNAVAILABLE;
	}
	*lease = LEASE;
	return SYSCALL_STATUS_OK;
}

syscall_status_t sleep_ms(size_t milliseconds) {
	cr_assert_eq(milliseconds, 50u);
	sleeps++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t tty_session_get_attributes(cap_id_t lease, struct tty_attributes* attributes) {
	cr_assert_eq(lease, LEASE);
	*attributes = (struct tty_attributes){.local_flags = TTY_LOCAL_CANONICAL | TTY_LOCAL_ECHO | TTY_LOCAL_SIGNALS};
	return SYSCALL_STATUS_OK;
}

syscall_status_t tty_session_set_attributes(
		cap_id_t lease, enum tty_attribute_action action, const struct tty_attributes* attributes) {
	cr_assert_eq(lease, LEASE);
	cr_assert_eq(action, TTY_ATTRIBUTES_FLUSH);
	applied = *attributes;
	return fail_attributes ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

syscall_status_t tty_session_release_exclusive(cap_id_t lease) {
	cr_assert_eq(lease, LEASE);
	released++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	cr_assert_eq(cap, LEASE);
	dropped++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t stream_read(cap_id_t cap, void* data, size_t size, size_t* read) {
	cr_assert_eq(cap, LEASE);
	cr_assert_eq(size, 1u);
	cr_assert_lt(input_offset, input_size);
	*(uint8_t*)data = input[input_offset++];
	*read = 1u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t stream_write(cap_id_t cap, const void* data, size_t size, size_t* written) {
	cr_assert_eq(cap, LEASE);
	cr_assert_leq(output_size + size, sizeof(output));
	memcpy(output + output_size, data, size);
	output_size += size;
	*written = size;
	return SYSCALL_STATUS_OK;
}

static void reset(void) {
	input = NULL;
	input_size = input_offset = output_size = 0u;
	acquired = released = dropped = unavailable_acquisitions = sleeps = 0u;
	fail_attributes = false;
	applied = (struct tty_attributes){0};
	memset(output, 0, sizeof(output));
}

Test(login_tty, password_is_not_echoed_and_attributes_are_restored, .init = reset) {
	static const uint8_t typed[] = "secret\n";
	input = typed;
	input_size = sizeof(typed) - 1u;
	struct login_tty tty = {.owner = OWNER, .tty_pid = TTY_PID};
	uint8_t secret[32] = {0};
	size_t size = 0u;
	cr_assert_eq(login_tty_read_password(&tty, secret, sizeof(secret), &size), SYSCALL_STATUS_OK);
	cr_assert_eq(size, 6u);
	cr_assert_arr_eq(secret, "secret", size);
	cr_assert_eq(output_size, sizeof("Password: \n") - 1u);
	cr_assert_arr_eq(output, "Password: \n", output_size);
	cr_assert_eq(applied.local_flags & (TTY_LOCAL_CANONICAL | TTY_LOCAL_ECHO | TTY_LOCAL_SIGNALS), 0u);
	cr_assert_eq(acquired, 1u);
	cr_assert_eq(released, 1u);
	cr_assert_eq(dropped, 1u);
}

Test(login_tty, cancellation_wipes_input_and_releases_the_lease, .init = reset) {
	static const uint8_t typed[] = {'s', 'e', 'c', 3u};
	input = typed;
	input_size = sizeof(typed);
	struct login_tty tty = {.owner = OWNER, .tty_pid = TTY_PID};
	uint8_t secret[8];
	memset(secret, 0xa5, sizeof(secret));
	size_t size = 1u;
	cr_assert_eq(
			login_tty_read_line(&tty, "Password: ", false, secret, sizeof(secret), &size), SYSCALL_STATUS_UNAVAILABLE);
	for (size_t i = 0u; i < sizeof(secret); i++) cr_assert_eq(secret[i], 0u);
	cr_assert_eq(size, 0u);
	cr_assert_eq(released, 1u);
}

Test(login_tty, failed_setup_releases_the_lease, .init = reset) {
	struct login_tty tty = {.owner = OWNER, .tty_pid = TTY_PID};
	uint8_t secret[8] = {0};
	size_t size = 0u;
	fail_attributes = true;
	cr_assert_eq(login_tty_read_line(&tty, "Password: ", false, secret, sizeof(secret), &size), SYSCALL_STATUS_FAILED);
	cr_assert_eq(released, 1u);
}

Test(login_tty, waits_for_a_previous_owner_to_release_the_terminal, .init = reset) {
	static const uint8_t typed[] = "alice\n";
	input = typed;
	input_size = sizeof(typed) - 1u;
	unavailable_acquisitions = 2u;
	struct login_tty tty = {.owner = OWNER, .tty_pid = TTY_PID};
	uint8_t name[16] = {0};
	size_t size = 0u;
	cr_assert_eq(login_tty_read_line(&tty, "login: ", true, name, sizeof(name), &size), SYSCALL_STATUS_OK);
	cr_assert_eq(size, 5u);
	cr_assert_arr_eq(name, "alice", size);
	cr_assert_eq(output_size, sizeof("login: alice\n") - 1u);
	cr_assert_arr_eq(output, "login: alice\n", output_size);
	cr_assert_eq(acquired, 3u);
	cr_assert_eq(sleeps, 2u);
	cr_assert_eq(released, 1u);
}
