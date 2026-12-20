#include "tty.h"

#include <string.h>

#include <protocol/tty_session.h>
#include <system/capability.h>
#include <system/time.h>
#include <runtime/stream.h>
#include <runtime/tty_session.h>

void login_wipe(void* data, size_t size) {
	volatile uint8_t* bytes = data;
	while (size-- != 0u) *bytes++ = 0u;
}

syscall_status_t login_tty_read_password(
		const struct login_tty* tty, uint8_t* buffer, size_t capacity, size_t* out_size) {
	return login_tty_read_line(tty, "Password: ", false, buffer, capacity, out_size);
}

static syscall_status_t write_all(cap_id_t lease, const void* data, size_t size) {
	const uint8_t* bytes = data;
	while (size != 0u) {
		size_t written = 0u;
		syscall_status_t status = stream_write(lease, bytes, size, &written);
		if (status != SYSCALL_STATUS_OK) return status;
		if (written == 0u || written > size) return SYSCALL_STATUS_FAILED;

		bytes += written;
		size -= written;
	}
	return SYSCALL_STATUS_OK;
}

static void erase_character(uint8_t* buffer, size_t* count) {
	uint8_t byte;
	do {
		byte = buffer[--*count];
		buffer[*count] = 0u;
	} while (*count != 0u && (byte & 0xc0u) == 0x80u);
}

syscall_status_t login_tty_read_line(const struct login_tty* tty, const char* prompt, bool echo, uint8_t* buffer,
		size_t capacity, size_t* out_size) {
	if (tty == NULL || tty->owner == CAP_ID_INVALID || tty->tty_pid == PROCESS_PID_INVALID || prompt == NULL ||
			buffer == NULL || capacity == 0u || out_size == NULL)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_size = 0u;

	cap_id_t lease = CAP_ID_INVALID;
	syscall_status_t status;
	for (;;) {
		status = tty_session_acquire_exclusive(tty->owner, tty->tty_pid, &lease);
		if (status != SYSCALL_STATUS_UNAVAILABLE) break;
		status = sleep_ms(50u);
		if (status != SYSCALL_STATUS_OK) return status;
	}
	if (status != SYSCALL_STATUS_OK) return status;

	struct tty_attributes attributes;
	status = tty_session_get_attributes(lease, &attributes);
	if (status != SYSCALL_STATUS_OK) goto done;

	attributes.local_flags &=
			~(TTY_LOCAL_CANONICAL | TTY_LOCAL_ECHO | TTY_LOCAL_ECHO_ERASE | TTY_LOCAL_ECHO_NEWLINE | TTY_LOCAL_SIGNALS);
	attributes.minimum = 1u;
	attributes.timeout_deciseconds = 0u;

	status = tty_session_set_attributes(lease, TTY_ATTRIBUTES_FLUSH, &attributes);
	if (status != SYSCALL_STATUS_OK) goto done;
	status = write_all(lease, prompt, strlen(prompt));
	if (status != SYSCALL_STATUS_OK) goto done;

	size_t count = 0u;
	for (;;) {
		uint8_t byte = 0u;
		size_t read = 0u;
		status = stream_read(lease, &byte, 1u, &read);
		if (status != SYSCALL_STATUS_OK || read != 1u) {
			if (status == SYSCALL_STATUS_OK) status = SYSCALL_STATUS_FAILED;
			break;
		}

		if (byte == '\n' || byte == '\r') {
			*out_size = count;
			break;
		}
		if (byte == 3u || byte == 4u) {
			status = SYSCALL_STATUS_UNAVAILABLE;
			break;
		}
		if (byte == 8u || byte == 127u) {
			if (count != 0u) {
				erase_character(buffer, &count);
				if (echo && (status = write_all(lease, "\b \b", 3u)) != SYSCALL_STATUS_OK) break;
			}
			continue;
		}
		if (byte == 21u) {
			while (count != 0u) {
				erase_character(buffer, &count);
				if (echo && (status = write_all(lease, "\b \b", 3u)) != SYSCALL_STATUS_OK) break;
			}
			if (status != SYSCALL_STATUS_OK) break;
			continue;
		}
		if (byte < 0x20u) continue;

		if (count == capacity) {
			status = SYSCALL_STATUS_DENIED;
			break;
		}

		buffer[count++] = byte;
		if (echo && (status = write_all(lease, &byte, 1u)) != SYSCALL_STATUS_OK) break;
	}

	if (write_all(lease, "\n", 1u) != SYSCALL_STATUS_OK && status == SYSCALL_STATUS_OK) status = SYSCALL_STATUS_FAILED;

done:
	if (tty_session_release_exclusive(lease) != SYSCALL_STATUS_OK) status = SYSCALL_STATUS_FAILED;

	(void)cap_drop(lease);

	if (status != SYSCALL_STATUS_OK) {
		login_wipe(buffer, capacity);
		*out_size = 0u;
	}
	return status;
}
