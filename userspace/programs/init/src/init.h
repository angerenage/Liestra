#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <base/cap.h>

/* Validated state retained by init after its CRT startup has completed. */
struct init_state {
	cap_id_t kernel_resources_cap;
	cap_id_t serial_cap; /* Raw kernel serial capability, private to init. */
	cap_id_t output_stream_cap;
	cap_id_t terminal_cap;
	process_id_t terminal_pid;
	cap_id_t memory_allocator_cap;
	cap_id_t registry_cap;
	cap_id_t context_manager_cap;
	process_id_t context_manager_pid;
	cap_id_t host_environment_cap;
	cap_id_t host_shadow_cap;
	cap_id_t initial_shadow_cap;
	cap_id_t input_context_cap;
	cap_id_t device_admin_context_cap;
	cap_id_t device_admin_control_cap;
	cap_id_t vfs_mount_context_cap;
	cap_id_t vfs_identity_request;
	cap_id_t vfs_identity_reply;
	process_id_t vfs_pid;
	cap_id_t identity_public_cap;
	cap_id_t identity_admin_cap;
	cap_id_t identity_binder_cap;
	cap_id_t session_environment_cap;
	cap_id_t session_environment_domain_cap;
	cap_id_t session_domain_cap;
	cap_id_t session_manager_cap;
	process_id_t session_manager_pid;
	bool session_authenticator_installed;
	uint32_t argc;
	const char* argv_data;
	size_t argv_size;
};

extern struct init_state g_init;
