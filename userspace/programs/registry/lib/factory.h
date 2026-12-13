#pragma once

#include <base/cap.h>
#include <base/process.h>
#include <base/syscall.h>

/* Construct a provider-local factory for an existing service grant. The caller
 * owns the factory grant and drops it after registration. */
syscall_status_t registry_static_factory_create(
		process_id_t registry_pid, cap_id_t service, cap_rights_t rights, cap_id_t* out_factory);
