#pragma once

#include <stdbool.h>
#include <stddef.h>

#include <runtime/program.h>

#include "init.h"

/* Start the registry, receive its delegable service capability, and retain process authority. */
bool bootstrap_launch_registry(struct init_state* init, cap_id_t* out_process_cap);

/* Start the context manager, retain its administrative grants, and install the initial Host context. */
bool bootstrap_launch_context_manager(struct init_state* init, cap_id_t* out_process_cap);

/* Start VFS and retain its administrative context grant. */
bool bootstrap_launch_vfs(struct init_state* init, cap_id_t* out_process_cap);

/* Start the Host identity manager from the mounted root and retain its ready grants. */
bool bootstrap_launch_identity_manager(struct init_state* init, cap_id_t* out_process_cap);

/* Launch the Session Manager from the persistent root and install its authenticator. */
bool installed_launch_session_manager(struct init_state* init, cap_id_t* out_process_cap);

/* Load and start one supervised userspace boot module with arguments and application capabilities. */
bool bootstrap_launch(const struct init_state* init, const char* module_name, const char* description, size_t argc,
		const char* const argv[], size_t capability_count, const struct program_capability_argument capabilities[],
		cap_id_t* out_process_cap);

/* Launch a boot module with an explicitly selected runtime context. */
bool bootstrap_launch_in_context(const struct init_state* init, cap_id_t context, const char* module_name,
		const char* description, size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap);

/* Launch the framebuffer terminal and receive its private capability. */
bool bootstrap_launch_terminal(struct init_state* init, cap_id_t framebuffer, cap_id_t* out_process_cap);

/* Launch the TTY session with the system terminal connected to standard input. */
bool bootstrap_launch_terminal_session(const struct init_state* init, const char* module_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap);

/* Launch a program with the TTY session as delegable standard input and output. */
bool bootstrap_launch_interactive(const struct init_state* init, const char* module_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap);

/* Load and start one installed program from /bin through VFS and the userspace loader. */
bool installed_launch(const struct init_state* init, const char* file_name, const char* description, size_t argc,
		const char* const argv[], size_t capability_count, const struct program_capability_argument capabilities[],
		cap_id_t* out_process_cap);

/* Launch an installed program with an explicitly selected runtime context. */
bool installed_launch_in_context(const struct init_state* init, cap_id_t context, const char* file_name,
		const char* description, size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap);

/* Launch an installed TTY session with the terminal connected to standard input. */
bool installed_launch_terminal_session(const struct init_state* init, const char* file_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap);

/* Launch an installed interactive program under the active TTY session. */
bool installed_launch_interactive(const struct init_state* init, const char* file_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap);
