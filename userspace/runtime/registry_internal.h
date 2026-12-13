#pragma once

#include <runtime/registry.h>

static inline struct registry_call_result local_error(enum registry_status status, syscall_status_t transport) {
	return (struct registry_call_result){.status = status, .transport_status = transport};
}

/* Resolve the registry PID and pin its capability until registry_use_end(). */
struct registry_call_result registry_get_pid(process_id_t* out_pid, cap_id_t* out_registry_cap);

/* Decrement the registry capability pin count. Must be called after a successful registry_get_pid(). */
void registry_use_end(void);

/* Fixed-size call and explicit delegation helpers shared with the publication library. */
struct registry_call_result registry_call_fixed_cap(
		cap_id_t capability, const void* request, size_t request_size, void* response, size_t response_size);

/* Delegate a capability to the registry process. The caller must own the source grant. */
struct registry_call_result registry_delegate_grant(
		cap_id_t source, process_id_t registry_pid, cap_rights_t rights, cap_id_t* out);
