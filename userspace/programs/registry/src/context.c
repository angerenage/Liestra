#include <system/process.h>
#include <runtime/context_manager.h>

#include "registry.h"

static enum registry_status validate_grant(
		cap_id_t self, cap_id_t provider, process_id_t caller, cap_id_t context, cap_rights_t rights) {
	bool valid = false;
	if (self == CAP_ID_INVALID || provider == CAP_ID_INVALID || caller == PROCESS_PID_INVALID ||
			context == CAP_ID_INVALID)
		return REGISTRY_STATUS_DENIED;
	syscall_status_t status = process_validate_delegated_capability(self, context, rights, caller, provider, &valid);
	if (status != SYSCALL_STATUS_OK) return REGISTRY_STATUS_RESOURCE_FAILURE;
	return valid ? REGISTRY_STATUS_OK : REGISTRY_STATUS_DENIED;
}

enum registry_status registry_context_resolve(cap_id_t self, cap_id_t provider, process_id_t caller, cap_id_t context,
		cap_rights_t rights, struct registry_view* out) {
	struct context_info info = {0};
	enum registry_status validation = validate_grant(self, provider, caller, context, rights);
	if (validation != REGISTRY_STATUS_OK) return validation;

	/* Provider identity alone does not distinguish an environment, manager or context. */
	syscall_status_t status = context_get_info(context, &info);
	if (status != SYSCALL_STATUS_OK || info.id == CONTEXT_ID_INVALID || info.environment_id == ENVIRONMENT_ID_INVALID)
		return REGISTRY_STATUS_DENIED;
	*out = (struct registry_view){.environment = info.environment_id, .context = info.id};
	return REGISTRY_STATUS_OK;
}

enum registry_status registry_scope_resolve(cap_id_t self, cap_id_t provider, process_id_t caller, cap_id_t authority,
		enum registry_scope scope, struct registry_scope_key* out) {
	struct registry_view view = {0};
	enum registry_status status;
	if (scope == REGISTRY_SCOPE_CONTEXT) {
		status =
				registry_context_resolve(self, provider, caller, authority, REGISTRY_CONTEXT_PUBLICATION_RIGHTS, &view);
	}
	else if (scope == REGISTRY_SCOPE_ENVIRONMENT) {
		struct environment_info info = {0};
		status = validate_grant(self, provider, caller, authority, REGISTRY_ENVIRONMENT_PUBLICATION_RIGHTS);
		if (status == REGISTRY_STATUS_OK) {
			if (environment_get_info(authority, &info) != SYSCALL_STATUS_OK || info.id == ENVIRONMENT_ID_INVALID)
				return REGISTRY_STATUS_DENIED;
			view.environment = info.id;
		}
	}
	else return REGISTRY_STATUS_INVALID_ARGUMENT;
	if (status == REGISTRY_STATUS_OK) *out = (struct registry_scope_key){.scope = scope, .view = view};
	return status;
}
