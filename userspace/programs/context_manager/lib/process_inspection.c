#include <system/capability.h>
#include <runtime/process_inspection.h>

struct registry_call_result process_inspection_acquire(struct registry_service_handle* out) {
	const struct registry_protocol_query query = {
		.namespace_path = PROCESS_INSPECTION_NAMESPACE,
		.protocol = PROCESS_INSPECTION_PROTOCOL_NAME,
		.major = 1u,
		.minor = 0u,
	};
	return registry_acquire(&query, PROCESS_INSPECTION_SERVICE_NAME, out);
}

syscall_status_t process_inspection_list(cap_id_t inspection, process_domain_id_t domain, environment_id_t environment,
		bool recursive, size_t offset, struct process_domain_process_info* out, size_t capacity, size_t* returned) {
	if (returned == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*returned = 0u;
	if (inspection == CAP_ID_INVALID || capacity > CAP_MAX_RESPONSE_SIZE / sizeof(*out) ||
			(capacity != 0u && out == NULL))
		return SYSCALL_STATUS_BAD_ARGUMENT;
	const struct process_inspection_list_request request = {
		.op = PROCESS_INSPECTION_OP_LIST,
		.recursive = recursive ? 1u : 0u,
		.domain = domain,
		.environment = environment,
		.offset = offset,
		.capacity = capacity
	};
	syscall_result_t result = cap_call_syscall(inspection, &request, sizeof(request), out, capacity * sizeof(*out));
	if (result.status != SYSCALL_STATUS_OK) return result.status;
	if (result.value > capacity * sizeof(*out) || result.value % sizeof(*out) != 0u) return SYSCALL_STATUS_FAILED;
	*returned = result.value / sizeof(*out);
	return SYSCALL_STATUS_OK;
}
