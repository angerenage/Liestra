#pragma once

#include <base/cap.h>
#include <base/syscall.h>

/* Bind the initial context to the configured group named root. */
syscall_status_t init_bind_root_group(cap_id_t public_cap, cap_id_t binder_cap, cap_id_t context);

/* Bind the input context to the configured group named input. */
syscall_status_t init_bind_input_group(cap_id_t public_cap, cap_id_t binder_cap, cap_id_t context);

/* Bind the device administration context to the configured group named device-admin. */
syscall_status_t init_bind_device_admin(cap_id_t public_cap, cap_id_t binder_cap, cap_id_t context);

/* Replace the boot policy with the system identity configuration. */
syscall_status_t init_reload_system_identities(cap_id_t admin_cap);
