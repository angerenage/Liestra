#pragma once

#include <base/cap.h>
#include <base/syscall.h>

/* Bind the initial context to the configured group named root. */
syscall_status_t init_bind_root_group(cap_id_t public_cap, cap_id_t binder_cap, cap_id_t context);

/* Load the boot identities before binding the initial context. */
syscall_status_t init_load_base_identities(
		cap_id_t public_cap, cap_id_t admin_cap, cap_id_t binder_cap, cap_id_t context);
