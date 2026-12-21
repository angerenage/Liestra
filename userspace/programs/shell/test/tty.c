#include "tty.h"

#include <system/time.h>

#include <criterion/criterion.h>

static unsigned unavailable_probes, unavailable_sets, unavailable_restores, sleeps, copies;

syscall_status_t sleep_ms(size_t milliseconds) {
	cr_assert_eq(milliseconds, 50u);
	sleeps++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t tty_session_get_attributes(cap_id_t tty, struct tty_attributes* attributes) {
	cr_assert_eq(tty, 1u);
	if (unavailable_probes != 0u) {
		unavailable_probes--;
		return SYSCALL_STATUS_UNAVAILABLE;
	}
	*attributes = (struct tty_attributes){0};
	return SYSCALL_STATUS_OK;
}

syscall_status_t tty_session_set_attributes(
		cap_id_t tty, enum tty_attribute_action action, const struct tty_attributes* attributes) {
	(void)action;
	(void)attributes;
	cr_assert_eq(tty, 1u);
	if (unavailable_sets != 0u) {
		unavailable_sets--;
		return SYSCALL_STATUS_UNAVAILABLE;
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t tty_session_copy_selection(cap_id_t tty) {
	cr_assert_eq(tty, 1u);
	copies++;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t tty_session_get_info(cap_id_t tty, struct tty_session_get_info_response* info) {
	(void)tty;
	(void)info;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_get_cursor(cap_id_t tty, struct tty_session_get_cursor_response* cursor) {
	(void)tty;
	(void)cursor;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_get_selection(cap_id_t tty, struct tty_session_get_selection_response* selection) {
	(void)tty;
	(void)selection;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_set_selection(
		cap_id_t tty, struct tty_session_selection_position anchor, struct tty_session_selection_position focus) {
	(void)tty;
	(void)anchor;
	(void)focus;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_clear_selection(cap_id_t tty) {
	(void)tty;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_get_clipboard(cap_id_t tty, void* buffer, size_t capacity, size_t* size) {
	(void)tty;
	(void)buffer;
	(void)capacity;
	(void)size;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_set_clipboard(cap_id_t tty, const void* data, size_t size) {
	(void)tty;
	(void)data;
	(void)size;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_begin_foreground(cap_id_t tty, process_id_t pid) {
	(void)tty;
	(void)pid;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_attach_foreground(cap_id_t tty, process_id_t owner, cap_id_t process, process_id_t pid) {
	(void)tty;
	(void)owner;
	(void)process;
	(void)pid;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t tty_session_restore_foreground(cap_id_t tty) {
	cr_assert_eq(tty, 1u);
	if (unavailable_restores != 0u) {
		unavailable_restores--;
		return SYSCALL_STATUS_UNAVAILABLE;
	}
	return SYSCALL_STATUS_OK;
}

Test(shell_tty, waits_for_exclusive_access_and_retries_the_operation) {
	struct tty_attributes attributes = {0};
	unavailable_sets = 1u;
	unavailable_probes = 2u;
	sleeps = 0u;
	uint64_t before = shell_tty_generation();
	cr_assert_eq(shell_tty_set_attributes(1u, TTY_ATTRIBUTES_NOW, &attributes), SYSCALL_STATUS_OK);
	cr_assert_eq(sleeps, 2u);
	cr_assert_eq(shell_tty_generation(), before + 1u);
}

Test(shell_tty, preserves_unavailable_result_when_there_is_no_selection) {
	unavailable_probes = 0u;
	copies = 0u;
	cr_assert_eq(shell_tty_copy_selection(1u), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(copies, 2u);
}

Test(shell_tty, waits_for_foreground_transition_even_when_attributes_are_readable) {
	unavailable_probes = 0u;
	unavailable_restores = 3u;
	sleeps = 0u;
	cr_assert_eq(shell_tty_restore_foreground(1u), SYSCALL_STATUS_OK);
	cr_assert_eq(sleeps, 3u);
}

Test(shell_tty, restores_editor_attributes_after_a_foreground_transition) {
	struct tty_attributes attributes = {0};
	unavailable_probes = 0u;
	unavailable_sets = 3u;
	sleeps = 0u;
	cr_assert_eq(shell_tty_set_attributes(1u, TTY_ATTRIBUTES_NOW, &attributes), SYSCALL_STATUS_OK);
	cr_assert_eq(sleeps, 3u);
}
