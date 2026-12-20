#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <base/cap.h>
#include <base/syscall.h>

struct login_tty {
	cap_id_t owner;
	process_id_t tty_pid;
};

/* Read one line under an exclusive lease. Passwords are never echoed. */
syscall_status_t login_tty_read_line(
		const struct login_tty* tty, const char* prompt, bool echo, uint8_t* buffer, size_t capacity, size_t* out_size);

/* Read a password without displaying it. */
syscall_status_t login_tty_read_password(
		const struct login_tty* tty, uint8_t* buffer, size_t capacity, size_t* out_size);

/* Clear secrets even when the compiler can prove the buffer is no longer used. */
void login_wipe(void* data, size_t size);
