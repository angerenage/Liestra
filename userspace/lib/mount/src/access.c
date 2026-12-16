#include <stdio.h>

#include <protocol/identity_manager.h>
#include <protocol/vfs_admin.h>
#include <system/capability.h>
#include <runtime/context.h>
#include <runtime/identity_manager.h>

#include <mount/access.h>

bool mount_registry_ok(struct registry_call_result result) {
	return result.transport_status == SYSCALL_STATUS_OK && result.status == REGISTRY_STATUS_OK;
}

bool mount_access_open(const char* program, struct mount_access* access) {
	const struct registry_protocol_query identity = {
		.namespace_path = IDENTITY_MANAGER_NAMESPACE,
		.protocol = IDENTITY_MANAGER_PROTOCOL_NAME,
		.major = 1u,
	};
	const struct registry_protocol_query admin = {
		.namespace_path = VFS_ADMIN_NAMESPACE,
		.protocol = VFS_ADMIN_PROTOCOL_NAME,
		.major = 1u,
	};
	*access = (struct mount_access){.context = CAP_ID_INVALID, .admin = {.capability = CAP_ID_INVALID}};
	struct registry_service_handle manager = {.capability = CAP_ID_INVALID};
	if (!mount_registry_ok(registry_acquire(&identity, IDENTITY_MANAGER_SERVICE_NAME, &manager))) {
		fprintf(stderr, "%s: identity manager unavailable\n", program);
		return false;
	}
	struct identity_group_info group;
	syscall_status_t status = identity_find_group(manager.capability, "mount", &group);
	if (status == SYSCALL_STATUS_OK)
		status = identity_elevate(
				manager.capability, context_get_capability(), group.gid, CONTEXT_DEFAULT_RIGHTS, &access->context);
	(void)cap_drop(manager.capability);
	if (status != SYSCALL_STATUS_OK) {
		fprintf(stderr, "%s: cannot access mount context (%u)\n", program, (unsigned)status);
		return false;
	}
	if (!mount_registry_ok(
				registry_acquire_in_context(access->context, &admin, VFS_ADMIN_SERVICE_NAME, &access->admin))) {
		fprintf(stderr, "%s: VFS administration service unavailable\n", program);
		mount_access_close(access);
		return false;
	}
	return true;
}

void mount_access_close(struct mount_access* access) {
	if (access->admin.capability != CAP_ID_INVALID) (void)cap_drop(access->admin.capability);
	if (access->context != CAP_ID_INVALID) (void)cap_drop(access->context);
	access->admin.capability = access->context = CAP_ID_INVALID;
}

const char* mount_filesystem_error(struct filesystem_call_result result) {
	if (result.transport_status == SYSCALL_STATUS_DENIED) return "permission denied";
	if (result.transport_status != SYSCALL_STATUS_OK) return "filesystem transport failure";
	switch (result.status) {
	case FILESYSTEM_STATUS_NOT_FOUND:
		return "not found";
	case FILESYSTEM_STATUS_ALREADY_EXISTS:
		return "already mounted";
	case FILESYSTEM_STATUS_NOT_DIRECTORY:
		return "not a directory";
	case FILESYSTEM_STATUS_ACCESS_DENIED:
		return "permission denied";
	case FILESYSTEM_STATUS_READ_ONLY:
		return "read-only filesystem";
	case FILESYSTEM_STATUS_BUSY:
		return "target is busy";
	case FILESYSTEM_STATUS_INVALID_ARGUMENT:
		return "invalid argument";
	default:
		return "filesystem operation failed";
	}
}
