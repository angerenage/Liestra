#pragma once

#include <base/syscall.h>

#include <protocol/session_manager.h>

#define SESSION_MAX_CREDENTIALS 256u
#define SESSION_HASH_MAX 255u

struct session_credential {
	identity_uid_t uid;
	char hash[SESSION_HASH_MAX + 1u];
};

struct session_credentials {
	size_t count;
	struct session_credential entries[SESSION_MAX_CREDENTIALS];
};

/* Parse a complete credential catalogue from memory. */
syscall_status_t session_credentials_parse(const uint8_t* data, size_t size, struct session_credentials** out);

/* Read and parse a catalogue at a path relative to the VFS root. */
syscall_status_t session_credentials_load(const char* path, struct session_credentials** out);

/* Call the trusted frontend and wipe its response after verification. */
syscall_status_t session_credentials_verify(const struct session_credentials* credentials, cap_id_t frontend,
		identity_uid_t uid, process_id_t requester, enum session_frontend_purpose purpose);
