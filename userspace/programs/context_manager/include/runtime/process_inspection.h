#pragma once

#include <base/syscall.h>

#include <protocol/process_inspection.h>
#include <runtime/registry.h>

/* Acquire a context-scoped inspection capability from the Registry. */
struct registry_call_result process_inspection_acquire(struct registry_service_handle* out);

/* List entries within the acquired scope. Out-of-scope filters must fail. */
syscall_status_t process_inspection_list(cap_id_t inspection, process_domain_id_t domain, environment_id_t environment,
		bool recursive, size_t offset, struct process_domain_process_info* out, size_t capacity, size_t* returned);
