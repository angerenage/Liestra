#pragma once

#include <base/syscall.h>

#include <protocol/session_manager.h>

/* Authenticate uid through a trusted, delegable frontend and create a session. */
syscall_status_t session_open(cap_id_t manager, process_id_t manager_pid, identity_uid_t uid, cap_id_t frontend,
		struct session_open_response* out);

/* List a page of sessions in the manager's environment. */
syscall_status_t session_list(
		cap_id_t manager, size_t offset, struct session_info* out, size_t capacity, size_t* returned);

/* The trusted Identity Manager authenticates uid for the original requester. */
syscall_status_t session_authenticate(cap_id_t manager, identity_uid_t uid, process_id_t requester);

/* Read a session's immutable identifiers. */
syscall_status_t session_get_info(cap_id_t session, struct session_info* out);

/* Revoke the session and request termination of its process domain. */
syscall_status_t session_close(cap_id_t session);
