#include <string.h>

#include <system/capability.h>
#include <runtime/context_manager.h>

/* Some focused consumers mock only cap_call_syscall(). Keep the optional
 * issuance helpers from imposing unrelated linker requirements on them. */
#pragma weak cap_delegate
#pragma weak cap_revoke

static bool copy_name(char* out, const char* name) {
	if (name == NULL) return true;
	size_t length = strlen(name);
	if (length > CONTEXT_MANAGER_NAME_MAX) return false;
	memcpy(out, name, length + 1u);
	return true;
}

static bool rights_valid(cap_rights_t rights, cap_rights_t allowed) {
	return (rights & CAP_CALL) != 0u && (rights & ~allowed) == 0u;
}

static syscall_status_t fixed_call(cap_id_t cap, const void* req, size_t size, void* out, size_t out_size) {
	if (cap == CAP_ID_INVALID || out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	syscall_result_t result = cap_call_syscall(cap, req, size, out, out_size);
	if (result.status != SYSCALL_STATUS_OK) return result.status;
	return result.value == out_size ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED;
}

static syscall_status_t grant_call(cap_id_t cap, const void* req, size_t size, cap_id_t* out) {
	struct context_manager_cap_response response = {0};
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = CAP_ID_INVALID;
	syscall_status_t status = fixed_call(cap, req, size, &response, sizeof(response));
	if (status != SYSCALL_STATUS_OK) return status;
	if (response.capability == CAP_ID_INVALID) return SYSCALL_STATUS_FAILED;
	*out = response.capability;
	return SYSCALL_STATUS_OK;
}

static syscall_status_t create_call(cap_id_t cap, const void* req, size_t size, cap_id_t* out, cap_id_t* out_shadow) {
	struct context_manager_create_response response = {0};
	syscall_status_t status = fixed_call(cap, req, size, &response, sizeof(response));
	if (status != SYSCALL_STATUS_OK) return status;
	if (response.capability == CAP_ID_INVALID || response.shadow == CAP_ID_INVALID) return SYSCALL_STATUS_FAILED;
	*out = response.capability;
	*out_shadow = response.shadow;
	return SYSCALL_STATUS_OK;
}

syscall_status_t context_manager_create_environment(
		cap_id_t manager, const char* name, cap_id_t* out, cap_id_t* out_shadow) {
	struct context_manager_create_environment_request req = {.header = {.op = CONTEXT_MANAGER_OP_CREATE_ENVIRONMENT}};
	if (out == NULL || out_shadow == NULL || out == out_shadow) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = *out_shadow = CAP_ID_INVALID;
	if (!copy_name(req.name, name)) return SYSCALL_STATUS_BAD_ARGUMENT;
	return create_call(manager, &req, sizeof(req), out, out_shadow);
}

syscall_status_t environment_get_info(cap_id_t environment, struct environment_info* out) {
	const struct context_manager_request_header req = {.op = ENVIRONMENT_OP_INFO};
	return fixed_call(environment, &req, sizeof(req), out, sizeof(*out));
}

syscall_status_t environment_create_context(
		cap_id_t environment, const char* name, cap_rights_t default_rights, cap_id_t* out, cap_id_t* out_shadow) {
	struct environment_create_context_request req = {
		.header = {.op = ENVIRONMENT_OP_CREATE_CONTEXT},
		.default_rights = default_rights,
	};
	if (out == NULL || out_shadow == NULL || out == out_shadow) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = *out_shadow = CAP_ID_INVALID;
	if (!copy_name(req.name, name) || !rights_valid(default_rights, CONTEXT_FULL_RIGHTS))
		return SYSCALL_STATUS_BAD_ARGUMENT;
	return create_call(environment, &req, sizeof(req), out, out_shadow);
}

syscall_status_t environment_list_contexts(
		cap_id_t environment, size_t offset, struct context_info* out, size_t capacity, size_t* returned) {
	const struct environment_list_contexts_request req = {
		.header = {.op = ENVIRONMENT_OP_LIST_CONTEXTS},
		.offset = offset,
		.capacity = capacity,
	};
	if (returned == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*returned = 0u;
	if (environment == CAP_ID_INVALID || capacity > CAP_MAX_RESPONSE_SIZE / sizeof(*out) ||
			(capacity != 0u && out == NULL))
		return SYSCALL_STATUS_BAD_ARGUMENT;
	syscall_result_t result = cap_call_syscall(environment, &req, sizeof(req), out, capacity * sizeof(*out));
	if (result.status != SYSCALL_STATUS_OK) return result.status;
	if (result.value > capacity * sizeof(*out) || result.value % sizeof(*out) != 0u) return SYSCALL_STATUS_FAILED;
	*returned = result.value / sizeof(*out);
	return SYSCALL_STATUS_OK;
}

syscall_status_t environment_acquire_context(
		cap_id_t environment, context_id_t id, cap_rights_t rights, cap_id_t* out) {
	const struct environment_acquire_context_request req = {
		.header = {.op = ENVIRONMENT_OP_ACQUIRE_CONTEXT},
		.id = id,
		.rights = rights,
	};
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = CAP_ID_INVALID;
	if (id == CONTEXT_ID_INVALID || !rights_valid(rights, CONTEXT_FULL_RIGHTS)) return SYSCALL_STATUS_BAD_ARGUMENT;
	return grant_call(environment, &req, sizeof(req), out);
}

syscall_status_t environment_acquire_domain(cap_id_t environment, cap_rights_t rights, cap_id_t* out) {
	const struct environment_acquire_domain_request req = {
		.header = {.op = ENVIRONMENT_OP_ACQUIRE_DOMAIN}, .rights = rights
	};
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = CAP_ID_INVALID;
	if (!rights_valid(rights, PROCESS_DOMAIN_FULL_RIGHTS)) return SYSCALL_STATUS_BAD_ARGUMENT;
	return grant_call(environment, &req, sizeof(req), out);
}

syscall_status_t context_get_info(cap_id_t context, struct context_info* out) {
	const struct context_manager_request_header req = {.op = CONTEXT_OP_INFO};
	return fixed_call(context, &req, sizeof(req), out, sizeof(*out));
}

syscall_status_t context_issue(cap_id_t context, process_id_t manager_pid, cap_id_t parent, process_id_t target,
		cap_rights_t rights, cap_id_t* out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = CAP_ID_INVALID;
	if (context == CAP_ID_INVALID || parent == CAP_ID_INVALID || manager_pid == PROCESS_PID_INVALID ||
			target == PROCESS_PID_INVALID || !rights_valid(rights, CONTEXT_DEFAULT_RIGHTS))
		return SYSCALL_STATUS_BAD_ARGUMENT;
	if (cap_delegate == NULL) return SYSCALL_STATUS_FAILED;

	struct context_issue_request req = {.header = {.op = CONTEXT_OP_ISSUE}, .target = target, .rights = rights};
	syscall_status_t status = cap_delegate(parent, manager_pid, CAP_DERIVE, &req.parent);
	if (status != SYSCALL_STATUS_OK) return status;
	status = grant_call(context, &req, sizeof(req), out);
	if (status != SYSCALL_STATUS_OK && cap_revoke != NULL) (void)cap_revoke(req.parent, 0u);
	return status;
}
