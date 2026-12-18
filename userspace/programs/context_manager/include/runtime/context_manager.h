#pragma once

#include <base/syscall.h>

#include <protocol/context_manager.h>

/* Creates an environment and returns its capability and shadow authority. */
syscall_status_t context_manager_create_environment(
		cap_id_t manager, const char* name, cap_id_t* out, cap_id_t* out_shadow);

/* Retrieves metadata for an environment capability. */
syscall_status_t environment_get_info(cap_id_t environment, struct environment_info* out);

/* Creates a context and returns its capability and shadow authority. */
syscall_status_t environment_create_context(
		cap_id_t environment, const char* name, cap_rights_t default_rights, cap_id_t* out, cap_id_t* out_shadow);

/* Lists a page of context metadata from an environment. */
syscall_status_t environment_list_contexts(
		cap_id_t environment, size_t offset, struct context_info* out, size_t capacity, size_t* returned);

/* Acquires the context by ID. Returns UNAVAILABLE if the ID is absent from the environment. */
syscall_status_t environment_acquire_context(cap_id_t environment, context_id_t id, cap_rights_t rights, cap_id_t* out);

/* Acquires a process-domain capability for an environment. */
syscall_status_t environment_acquire_domain(cap_id_t environment, cap_rights_t rights, cap_id_t* out);

/* Retrieves metadata for a context capability. */
syscall_status_t context_get_info(cap_id_t context, struct context_info* out);

/* Issues a context capability to a target process with the requested rights.
 * The parent must be a direct grant to the Context Manager with CAP_DERIVE. */
syscall_status_t context_issue(cap_id_t context, process_id_t manager_pid, cap_id_t parent, process_id_t target,
		cap_rights_t rights, cap_id_t* out);
