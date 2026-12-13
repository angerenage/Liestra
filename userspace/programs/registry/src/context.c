#include <system/process.h>
#include <runtime/context_manager.h>

#include "registry.h"

enum registry_status registry_context_validate(
		cap_id_t self, cap_id_t provider, process_id_t caller, cap_id_t context) {
	struct context_info info = {0};
	bool valid = false;
	if (self == CAP_ID_INVALID || provider == CAP_ID_INVALID || caller == PROCESS_PID_INVALID ||
			context == CAP_ID_INVALID)
		return REGISTRY_STATUS_DENIED;
	syscall_status_t status = process_validate_delegated_capability(
			self, context, REGISTRY_CONTEXT_PROOF_RIGHTS, caller, provider, &valid);
	if (status != SYSCALL_STATUS_OK) return REGISTRY_STATUS_RESOURCE_FAILURE;
	if (!valid) return REGISTRY_STATUS_DENIED;

	/* Provider identity alone does not distinguish an environment, manager or context. */
	status = context_get_info(context, &info);
	if (status != SYSCALL_STATUS_OK || info.id == CONTEXT_ID_INVALID || info.environment_id == ENVIRONMENT_ID_INVALID)
		return REGISTRY_STATUS_DENIED;
	return REGISTRY_STATUS_OK;
}
