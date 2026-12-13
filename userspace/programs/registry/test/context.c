#include <string.h>

#include <system/capability.h>
#include <system/process.h>
#include <runtime/context_manager.h>

#include <criterion/criterion.h>

#include "registry.h"

static bool valid = true;
static syscall_status_t validation_status = SYSCALL_STATUS_OK;
static syscall_status_t info_status = SYSCALL_STATUS_OK;
static size_t validation_calls;
static size_t info_calls;
static size_t info_size = sizeof(struct context_info);
static struct context_info info = {
	.id = 4u, .environment_id = 2u, .default_rights = CONTEXT_DEFAULT_RIGHTS, .name = "test"
};

syscall_status_t process_validate_delegated_capability(cap_id_t self, cap_id_t capability, cap_rights_t rights,
		process_id_t delegator, cap_id_t provider, bool* out_valid) {
	validation_calls++;
	cr_assert_eq(self, 10u);
	cr_assert_eq(capability, 20u);
	cr_assert_eq(rights, CAP_CALL | CAP_READ);
	cr_assert_eq(delegator, 30u);
	cr_assert_eq(provider, 40u);
	*out_valid = valid;
	return validation_status;
}

syscall_result_t cap_call_syscall(
		cap_id_t cap, const void* request, size_t request_size, void* response, size_t response_capacity) {
	const struct context_manager_request_header* header = request;
	info_calls++;
	cr_assert_eq(cap, 20u);
	cr_assert_eq(request_size, sizeof(*header));
	cr_assert_eq(header->op, CONTEXT_OP_INFO);
	cr_assert_eq(response_capacity, sizeof(info));
	if (info_status != SYSCALL_STATUS_OK) return syscall_result_error(info_status, 0u);
	memcpy(response, &info, sizeof(info));
	return syscall_result_ok(info_size);
}

static struct registry_view view;
static enum registry_status validate(void) {
	return registry_context_resolve(10u, 40u, 30u, 20u, REGISTRY_CONTEXT_PROOF_RIGHTS, &view);
}

Test(registry_context, resolves_context_from_authenticated_grant) {
	cr_assert_eq(validate(), REGISTRY_STATUS_OK);
	cr_assert_eq(validation_calls, 1u);
	cr_assert_eq(info_calls, 1u);
	cr_assert_eq(view.context, 4u);
	cr_assert_eq(view.environment, 2u);
}

Test(registry_context, requires_provider_and_context) {
	cr_assert_eq(registry_context_resolve(10u, CAP_ID_INVALID, 30u, 20u, REGISTRY_CONTEXT_PROOF_RIGHTS, &view),
			REGISTRY_STATUS_DENIED);
	cr_assert_eq(registry_context_resolve(10u, 40u, 30u, CAP_ID_INVALID, REGISTRY_CONTEXT_PROOF_RIGHTS, &view),
			REGISTRY_STATUS_DENIED);
	cr_assert_eq(validation_calls, 0u);
	cr_assert_eq(info_calls, 0u);
}

Test(registry_context, rejects_wrong_provider_or_delegator_without_invoking_grant) {
	valid = false;
	cr_assert_eq(validate(), REGISTRY_STATUS_DENIED);
	cr_assert_eq(validation_calls, 1u);
	cr_assert_eq(info_calls, 0u);
}

Test(registry_context, propagates_kernel_validation_failure_without_invoking_grant) {
	validation_status = SYSCALL_STATUS_FAILED;
	cr_assert_eq(validate(), REGISTRY_STATUS_RESOURCE_FAILURE);
	cr_assert_eq(info_calls, 0u);
}

Test(registry_context, rejects_other_objects_from_context_manager_provider) {
	info_status = SYSCALL_STATUS_BAD_ARGUMENT;
	cr_assert_eq(validate(), REGISTRY_STATUS_DENIED);
	cr_assert_eq(info_calls, 1u);
}

Test(registry_context, rejects_info_without_read_rights) {
	info_status = SYSCALL_STATUS_DENIED;
	cr_assert_eq(validate(), REGISTRY_STATUS_DENIED);
	cr_assert_eq(info_calls, 1u);
}

Test(registry_context, rejects_malformed_info_response) {
	info_size--;
	cr_assert_eq(validate(), REGISTRY_STATUS_DENIED);
	info_size = sizeof(info) + 1u;
	cr_assert_eq(validate(), REGISTRY_STATUS_DENIED);
	info_size = sizeof(info);
	info.id = CONTEXT_ID_INVALID;
	cr_assert_eq(validate(), REGISTRY_STATUS_DENIED);
	info.id = 4u;
	info.environment_id = ENVIRONMENT_ID_INVALID;
	cr_assert_eq(validate(), REGISTRY_STATUS_DENIED);
}

Test(registry_context, context_info_operation_is_distinct) {
	cr_assert_neq((uint32_t)CONTEXT_OP_INFO, (uint32_t)CONTEXT_MANAGER_OP_CREATE_ENVIRONMENT);
	cr_assert_neq((uint32_t)CONTEXT_OP_INFO, (uint32_t)ENVIRONMENT_OP_INFO);
	cr_assert_neq((uint32_t)CONTEXT_OP_INFO, (uint32_t)ENVIRONMENT_OP_CREATE_CONTEXT);
	cr_assert_neq((uint32_t)CONTEXT_OP_INFO, (uint32_t)ENVIRONMENT_OP_LIST_CONTEXTS);
	cr_assert_neq((uint32_t)CONTEXT_OP_INFO, (uint32_t)ENVIRONMENT_OP_ACQUIRE_CONTEXT);
	cr_assert_neq((uint32_t)CONTEXT_OP_INFO, (uint32_t)ENVIRONMENT_OP_ACQUIRE_DOMAIN);
}
