#include <system/capability.h>
#include <runtime/context.h>
#include <runtime/registry_publication.h>

#include "factory.h"
#include "registry_internal.h"

static cap_rights_t local_publication_rights(enum registry_scope scope) {
	switch (scope) {
	case REGISTRY_SCOPE_CONTEXT:
		return REGISTRY_CONTEXT_PUBLICATION_RIGHTS;
	case REGISTRY_SCOPE_ENVIRONMENT:
		return REGISTRY_ENVIRONMENT_PUBLICATION_RIGHTS;
	default:
		return 0u;
	}
}

/* The registry instance remains retained from PID resolution through delegation
 * and registration. The global authority is a call target, local ones are proofs. */
static struct registry_call_result advertise_factory(cap_id_t registry, process_id_t pid, enum registry_scope scope,
		cap_id_t authority, const struct registry_service_selector* selector, uint32_t minor, cap_id_t factory,
		cap_rights_t registry_rights, cap_rights_t client_rights) {
	struct registry_advertise_request request = {
		.header = {.op = REGISTRY_OP_ADVERTISE},
		.scope = scope,
		.selector = *selector,
		.minor = minor,
		.registry_rights = registry_rights,
		.client_rights = client_rights,
	};
	struct registry_response response;
	cap_id_t target = authority;
	struct registry_call_result result;
	if (scope != REGISTRY_SCOPE_GLOBAL) {
		result = registry_delegate_grant(authority, pid, local_publication_rights(scope), &request.authority);
		if (result.status != REGISTRY_STATUS_OK) return result;
		target = registry;
	}
	result = registry_delegate_grant(factory, pid, REGISTRY_FACTORY_RIGHTS, &request.factory);
	if (result.status == REGISTRY_STATUS_OK) {
		result = registry_call_fixed_cap(target, &request, sizeof(request), &response, sizeof(response));
		if (result.status == REGISTRY_STATUS_OK) result.status = response.status;
		if (result.status != REGISTRY_STATUS_OK) (void)cap_revoke(request.factory, 0u);
	}
	/* A successful local registration has already dropped this proof after deriving
	 * its guard. Retract on failure as well, including transport errors. */
	if (request.authority != CAP_ID_INVALID) (void)cap_revoke(request.authority, 0u);
	return result;
}

struct registry_call_result registry_advertise_factory_in_scope(enum registry_scope scope, cap_id_t authority,
		const struct registry_service_selector* selector, uint32_t minor, cap_id_t factory,
		cap_rights_t registry_rights, cap_rights_t client_rights) {
	process_id_t pid;
	cap_id_t registry;
	if (selector == NULL || factory == CAP_ID_INVALID || client_rights == 0u ||
			(registry_rights & (client_rights | CAP_DELEGATE)) != (client_rights | CAP_DELEGATE) ||
			(scope != REGISTRY_SCOPE_GLOBAL && local_publication_rights(scope) == 0u))
		return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	if (authority == CAP_ID_INVALID) return local_error(REGISTRY_STATUS_DENIED, SYSCALL_STATUS_OK);
	struct registry_call_result result = registry_get_pid(&pid, &registry);
	if (result.status != REGISTRY_STATUS_OK) return result;
	result = advertise_factory(
			registry, pid, scope, authority, selector, minor, factory, registry_rights, client_rights);
	registry_use_end();
	return result;
}

struct registry_call_result registry_advertise_factory(const struct registry_service_selector* selector, uint32_t minor,
		cap_id_t factory, cap_rights_t registry_rights, cap_rights_t client_rights) {
	return registry_advertise_factory_in_scope(
			REGISTRY_SCOPE_CONTEXT, context_get_capability(), selector, minor, factory, registry_rights, client_rights);
}

struct registry_call_result registry_advertise_in_context(cap_id_t context,
		const struct registry_service_selector* selector, uint32_t minor, cap_id_t service,
		cap_rights_t client_rights) {
	process_id_t pid;
	cap_id_t registry, factory = CAP_ID_INVALID;
	if (selector == NULL || context == CAP_ID_INVALID || service == CAP_ID_INVALID || client_rights == 0u)
		return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	struct registry_call_result result = registry_get_pid(&pid, &registry);
	if (result.status != REGISTRY_STATUS_OK) return result;
	cap_rights_t rights = client_rights | CAP_DELEGATE;
	syscall_status_t status = registry_static_factory_create(pid, service, rights, &factory);
	if (status == SYSCALL_STATUS_OK) {
		result = advertise_factory(
				registry, pid, REGISTRY_SCOPE_CONTEXT, context, selector, minor, factory, rights, client_rights);
		(void)cap_drop(factory);
	}
	else result = local_error(REGISTRY_STATUS_RESOURCE_FAILURE, status);
	registry_use_end();
	return result;
}

struct registry_call_result registry_advertise_with_authority(cap_id_t publication,
		const struct registry_service_selector* selector, uint32_t minor, cap_id_t service_capability,
		cap_rights_t registry_rights, cap_rights_t client_rights) {
	process_id_t pid;
	cap_id_t registry;
	cap_id_t factory = CAP_ID_INVALID;
	if (selector == NULL || service_capability == CAP_ID_INVALID || client_rights == 0u ||
			(registry_rights & (client_rights | CAP_DELEGATE)) != (client_rights | CAP_DELEGATE))
		return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	if (publication == CAP_ID_INVALID) return local_error(REGISTRY_STATUS_DENIED, SYSCALL_STATUS_OK);
	struct registry_call_result result = registry_get_pid(&pid, &registry);
	if (result.status != REGISTRY_STATUS_OK) return result;
	syscall_status_t status = registry_static_factory_create(pid, service_capability, registry_rights, &factory);
	if (status == SYSCALL_STATUS_OK) {
		result = advertise_factory(registry,
				pid,
				REGISTRY_SCOPE_GLOBAL,
				publication,
				selector,
				minor,
				factory,
				registry_rights,
				client_rights);
		(void)cap_drop(factory);
	}
	else result = local_error(REGISTRY_STATUS_RESOURCE_FAILURE, status);
	registry_use_end();
	return result;
}

struct registry_call_result registry_advertise_with_rights(const struct registry_service_selector* selector,
		uint32_t minor, cap_id_t service_capability, cap_rights_t registry_rights, cap_rights_t client_rights) {
	return registry_advertise_with_authority(
			registry_get_publication_capability(), selector, minor, service_capability, registry_rights, client_rights);
}

struct registry_call_result registry_advertise(const struct registry_service_selector* selector, uint32_t minor,
		cap_id_t service_capability, cap_rights_t client_rights) {
	return registry_advertise_with_rights(
			selector, minor, service_capability, client_rights | CAP_DELEGATE, client_rights);
}

struct registry_call_result registry_withdraw_in_scope(
		enum registry_scope scope, cap_id_t authority, const struct registry_service_selector* selector) {
	struct registry_withdraw_request request = {.header = {.op = REGISTRY_OP_WITHDRAW}, .scope = scope};
	struct registry_response response;
	if (selector == NULL || (scope != REGISTRY_SCOPE_GLOBAL && local_publication_rights(scope) == 0u))
		return local_error(REGISTRY_STATUS_INVALID_ARGUMENT, SYSCALL_STATUS_BAD_ARGUMENT);
	if (authority == CAP_ID_INVALID) return local_error(REGISTRY_STATUS_DENIED, SYSCALL_STATUS_OK);
	request.selector = *selector;
	if (scope == REGISTRY_SCOPE_GLOBAL) {
		struct registry_call_result result =
				registry_call_fixed_cap(authority, &request, sizeof(request), &response, sizeof(response));
		if (result.status == REGISTRY_STATUS_OK) result.status = response.status;
		return result;
	}
	process_id_t pid;
	cap_id_t registry;
	struct registry_call_result result = registry_get_pid(&pid, &registry);
	if (result.status != REGISTRY_STATUS_OK) return result;
	result = registry_delegate_grant(authority, pid, local_publication_rights(scope), &request.authority);
	if (result.status == REGISTRY_STATUS_OK) {
		result = registry_call_fixed_cap(registry, &request, sizeof(request), &response, sizeof(response));
		if (result.status == REGISTRY_STATUS_OK) result.status = response.status;
		(void)cap_revoke(request.authority, 0u);
	}
	registry_use_end();
	return result;
}

struct registry_call_result registry_withdraw_with_authority(
		cap_id_t publication, const struct registry_service_selector* selector) {
	return registry_withdraw_in_scope(REGISTRY_SCOPE_GLOBAL, publication, selector);
}

struct registry_call_result registry_withdraw(const struct registry_service_selector* selector) {
	return registry_withdraw_with_authority(registry_get_publication_capability(), selector);
}
