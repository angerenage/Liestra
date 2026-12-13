#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <runtime/registry_shadow.h>

#include "registry_internal.h"

static struct registry_call_result status_call(cap_id_t cap, const void* request, size_t size) {
	struct registry_response response;
	struct registry_call_result result = registry_call_fixed_cap(cap, request, size, &response, sizeof(response));
	if (result.status == REGISTRY_STATUS_OK) result.status = response.status;
	return result;
}

static struct registry_call_result grant_call(cap_id_t cap, const void* request, size_t size, cap_id_t* out) {
	struct registry_shadow_cap_response response = {0};
	struct registry_call_result result = registry_call_fixed_cap(cap, request, size, &response, sizeof(response));
	if (result.status == REGISTRY_STATUS_OK) {
		result.status = response.status;
		if (result.status == REGISTRY_STATUS_OK) {
			if (response.capability == CAP_ID_INVALID)
				return local_error(REGISTRY_STATUS_TRANSPORT_ERROR, SYSCALL_STATUS_FAILED);
			*out = response.capability;
		}
	}
	return result;
}

struct registry_call_result registry_create_shadow(cap_id_t allocator, enum registry_scope scope,
		environment_id_t environment, context_id_t context, process_id_t target, cap_id_t anchor, cap_id_t* out) {
	struct registry_create_shadow_request request = {
		.header = {.op = REGISTRY_OP_CREATE_SHADOW},
		.scope = scope,
		.environment = environment,
		.context = context,
		.target = target
	};
	process_id_t pid;
	cap_id_t registry;
	if (out == NULL) return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	*out = CAP_ID_INVALID;
	struct registry_call_result result = registry_get_pid(&pid, &registry);
	if (result.status != REGISTRY_STATUS_OK) return result;
	result = registry_delegate_grant(anchor, pid, REGISTRY_SHADOW_ANCHOR_RIGHTS, &request.anchor);
	if (result.status == REGISTRY_STATUS_OK) {
		result = grant_call(allocator, &request, sizeof(request), out);
		if (result.status != REGISTRY_STATUS_OK) (void)cap_revoke(request.anchor, 0u);
	}
	registry_use_end();
	return result;
}

struct registry_call_result registry_shadow_get_info(cap_id_t shadow, struct registry_shadow_info* out) {
	const struct registry_request_header request = {.op = REGISTRY_SHADOW_OP_INFO};
	struct registry_shadow_info_response response;
	if (out == NULL) return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	struct registry_call_result result =
			registry_call_fixed_cap(shadow, &request, sizeof(request), &response, sizeof(response));
	if (result.status == REGISTRY_STATUS_OK) {
		result.status = response.status;
		if (result.status == REGISTRY_STATUS_OK) *out = response.info;
	}
	return result;
}

struct registry_call_result registry_shadow_list_rules(cap_id_t shadow, uint64_t offset, uint64_t size,
		struct registry_shadow_rule* rules, uint64_t* out_returned, uint64_t* out_total) {
	const struct registry_shadow_list_request request = {
		.header = {.op = REGISTRY_SHADOW_OP_LIST_RULES}, .offset = offset, .size = size
	};
	struct registry_shadow_list_response* response;
	if (out_returned == NULL || out_total == NULL || (size != 0u && rules == NULL) ||
			size > (CAP_MAX_RESPONSE_SIZE - sizeof(*response)) / sizeof(*rules))
		return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	size_t capacity = sizeof(*response) + size * sizeof(*rules);
	response = malloc(capacity);
	if (response == NULL) return local_error(REGISTRY_STATUS_NO_MEMORY, SYSCALL_STATUS_FAILED);
	size_t actual = 0u;
	syscall_status_t status = cap_call(shadow, &request, sizeof(request), response, capacity, &actual);
	struct registry_call_result result = local_error(REGISTRY_STATUS_TRANSPORT_ERROR, status);
	if (status == SYSCALL_STATUS_OK) {
		if (actual < sizeof(*response) || response->returned > size ||
				actual != sizeof(*response) + response->returned * sizeof(*rules))
			result.transport_status = SYSCALL_STATUS_FAILED;
		else {
			result.status = response->status;
			if (result.status == REGISTRY_STATUS_OK) {
				if (response->returned != 0u) memcpy(rules, response->rules, response->returned * sizeof(*rules));
				*out_returned = response->returned;
				*out_total = response->total;
			}
		}
	}
	free(response);
	return result;
}

static struct registry_call_result rule_call(cap_id_t shadow, uint32_t op, const struct registry_shadow_rule* rule) {
	if (rule == NULL) return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	const struct registry_shadow_rule_request request = {.header = {.op = op}, .rule = *rule};
	return status_call(shadow, &request, sizeof(request));
}

struct registry_call_result registry_shadow_add_rule(cap_id_t shadow, const struct registry_shadow_rule* rule) {
	return rule_call(shadow, REGISTRY_SHADOW_OP_ADD_RULE, rule);
}

struct registry_call_result registry_shadow_remove_rule(cap_id_t shadow, const struct registry_shadow_rule* rule) {
	return rule_call(shadow, REGISTRY_SHADOW_OP_REMOVE_RULE, rule);
}

struct registry_call_result registry_shadow_clear_rules(cap_id_t shadow) {
	const struct registry_request_header request = {.op = REGISTRY_SHADOW_OP_CLEAR_RULES};
	return status_call(shadow, &request, sizeof(request));
}

struct registry_call_result registry_shadow_set_mode(cap_id_t shadow, enum registry_shadow_mode mode) {
	const struct registry_shadow_mode_request request = {.header = {.op = REGISTRY_SHADOW_OP_SET_MODE}, .mode = mode};
	return status_call(shadow, &request, sizeof(request));
}

static struct registry_call_result derive_call(cap_id_t shadow, uint32_t op, const struct registry_shadow_rule* rules,
		size_t count, cap_rights_t rights, cap_id_t* out) {
	struct registry_shadow_derive_request* request;
	if (out == NULL) return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	*out = CAP_ID_INVALID;
	if (rules == NULL || count == 0u || count > (CAP_MAX_REQUEST_SIZE - sizeof(*request)) / sizeof(*rules))
		return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	size_t size = sizeof(*request) + count * sizeof(*rules);
	request = malloc(size);
	if (request == NULL) return local_error(REGISTRY_STATUS_NO_MEMORY, SYSCALL_STATUS_FAILED);
	*request = (struct registry_shadow_derive_request){.header = {.op = op}, .rights = rights, .count = count};
	memcpy(request->rules, rules, count * sizeof(*rules));
	struct registry_call_result result = grant_call(shadow, request, size, out);
	free(request);
	return result;
}

struct registry_call_result registry_shadow_derive(
		cap_id_t shadow, const struct registry_shadow_rule* rules, size_t count, cap_rights_t rights, cap_id_t* out) {
	return derive_call(shadow, REGISTRY_SHADOW_OP_DERIVE, rules, count, rights, out);
}

struct registry_call_result registry_shadow_create_bypass(
		cap_id_t shadow, const struct registry_shadow_rule* rules, size_t count, cap_rights_t rights, cap_id_t* out) {
	return derive_call(shadow, REGISTRY_SHADOW_OP_CREATE_BYPASS, rules, count, rights, out);
}
