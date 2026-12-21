#include "tty.h"

#include <system/time.h>

static uint64_t generation;

uint64_t shell_tty_generation(void) {
	return __atomic_load_n(&generation, __ATOMIC_ACQUIRE);
}

syscall_status_t shell_tty_wait(cap_id_t tty, bool* out_waited) {
	if (out_waited == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_waited = false;

	for (;;) {
		struct tty_attributes attributes;
		syscall_status_t status = tty_session_get_attributes(tty, &attributes);
		if (status != SYSCALL_STATUS_UNAVAILABLE) return status;

		if (!*out_waited) __atomic_add_fetch(&generation, 1u, __ATOMIC_RELEASE);
		*out_waited = true;

		status = sleep_ms(50u);
		if (status != SYSCALL_STATUS_OK) return status;
	}
}

/* UNAVAILABLE can also mean, for example, that there is no selection. Retry
 * once after the terminal becomes accessible, then preserve that result. */
#define SHELL_TTY_RETRY(expression)                                                                                    \
	do {                                                                                                               \
		bool retried = false;                                                                                          \
		for (;;) {                                                                                                     \
			syscall_status_t status = (expression);                                                                    \
			if (status != SYSCALL_STATUS_UNAVAILABLE) return status;                                                   \
			bool waited = false;                                                                                       \
			if (shell_tty_wait(tty, &waited) != SYSCALL_STATUS_OK) return status;                                      \
			if (retried && !waited) return status;                                                                     \
			retried = true;                                                                                            \
		}                                                                                                              \
	} while (0)

#define SHELL_TTY_RETRY_TRANSITION(expression)                                                                         \
	do {                                                                                                               \
		for (;;) {                                                                                                     \
			syscall_status_t status = (expression);                                                                    \
			if (status != SYSCALL_STATUS_UNAVAILABLE) return status;                                                   \
			bool waited = false;                                                                                       \
			if (shell_tty_wait(tty, &waited) != SYSCALL_STATUS_OK) return status;                                      \
			if (!waited && sleep_ms(50u) != SYSCALL_STATUS_OK) return status;                                          \
		}                                                                                                              \
	} while (0)

syscall_status_t shell_tty_get_info(cap_id_t tty, struct tty_session_get_info_response* info) {
	SHELL_TTY_RETRY(tty_session_get_info(tty, info));
}

syscall_status_t shell_tty_get_cursor(cap_id_t tty, struct tty_session_get_cursor_response* cursor) {
	SHELL_TTY_RETRY(tty_session_get_cursor(tty, cursor));
}

syscall_status_t shell_tty_get_attributes(cap_id_t tty, struct tty_attributes* attributes) {
	SHELL_TTY_RETRY(tty_session_get_attributes(tty, attributes));
}

syscall_status_t shell_tty_set_attributes(
		cap_id_t tty, enum tty_attribute_action action, const struct tty_attributes* attributes) {
	SHELL_TTY_RETRY_TRANSITION(tty_session_set_attributes(tty, action, attributes));
}

syscall_status_t shell_tty_get_selection(cap_id_t tty, struct tty_session_get_selection_response* selection) {
	SHELL_TTY_RETRY(tty_session_get_selection(tty, selection));
}

syscall_status_t shell_tty_set_selection(
		cap_id_t tty, struct tty_session_selection_position anchor, struct tty_session_selection_position focus) {
	SHELL_TTY_RETRY(tty_session_set_selection(tty, anchor, focus));
}

syscall_status_t shell_tty_clear_selection(cap_id_t tty) {
	SHELL_TTY_RETRY(tty_session_clear_selection(tty));
}

syscall_status_t shell_tty_copy_selection(cap_id_t tty) {
	SHELL_TTY_RETRY(tty_session_copy_selection(tty));
}

syscall_status_t shell_tty_get_clipboard(cap_id_t tty, void* buffer, size_t capacity, size_t* size) {
	SHELL_TTY_RETRY(tty_session_get_clipboard(tty, buffer, capacity, size));
}

syscall_status_t shell_tty_set_clipboard(cap_id_t tty, const void* data, size_t size) {
	SHELL_TTY_RETRY(tty_session_set_clipboard(tty, data, size));
}

syscall_status_t shell_tty_begin_foreground(cap_id_t tty, process_id_t pid) {
	SHELL_TTY_RETRY(tty_session_begin_foreground(tty, pid));
}

syscall_status_t shell_tty_attach_foreground(cap_id_t tty, process_id_t owner, cap_id_t process, process_id_t pid) {
	SHELL_TTY_RETRY(tty_session_attach_foreground(tty, owner, process, pid));
}

syscall_status_t shell_tty_restore_foreground(cap_id_t tty) {
	SHELL_TTY_RETRY_TRANSITION(tty_session_restore_foreground(tty));
}
