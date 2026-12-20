#pragma once

#include <runtime/tty_session.h>

/* Wait for an exclusive TTY owner to release the terminal. */
syscall_status_t shell_tty_wait(cap_id_t tty, bool* out_waited);

/* Return the number of observed periods of exclusive TTY access. */
uint64_t shell_tty_generation(void);

/* Read the terminal dimensions, waiting for exclusive access to end. */
syscall_status_t shell_tty_get_info(cap_id_t tty, struct tty_session_get_info_response* info);

/* Read the terminal cursor position. */
syscall_status_t shell_tty_get_cursor(cap_id_t tty, struct tty_session_get_cursor_response* cursor);

/* Read the current terminal attributes. */
syscall_status_t shell_tty_get_attributes(cap_id_t tty, struct tty_attributes* attributes);

/* Apply terminal attributes using the selected action. */
syscall_status_t shell_tty_set_attributes(
		cap_id_t tty, enum tty_attribute_action action, const struct tty_attributes* attributes);

/* Read the active terminal selection. */
syscall_status_t shell_tty_get_selection(cap_id_t tty, struct tty_session_get_selection_response* selection);

/* Replace the terminal selection. */
syscall_status_t shell_tty_set_selection(
		cap_id_t tty, struct tty_session_selection_position anchor, struct tty_session_selection_position focus);

/* Clear the active terminal selection. */
syscall_status_t shell_tty_clear_selection(cap_id_t tty);

/* Copy the active selection to the clipboard. */
syscall_status_t shell_tty_copy_selection(cap_id_t tty);

/* Read the terminal clipboard. */
syscall_status_t shell_tty_get_clipboard(cap_id_t tty, void* buffer, size_t capacity, size_t* size);

/* Replace the terminal clipboard. */
syscall_status_t shell_tty_set_clipboard(cap_id_t tty, const void* data, size_t size);

/* Select a prepared child for foreground input. */
syscall_status_t shell_tty_begin_foreground(cap_id_t tty, process_id_t pid);

/* Attach the selected child's process capability. */
syscall_status_t shell_tty_attach_foreground(cap_id_t tty, process_id_t owner, cap_id_t process, process_id_t pid);

/* Return foreground control to the shell. */
syscall_status_t shell_tty_restore_foreground(cap_id_t tty);
