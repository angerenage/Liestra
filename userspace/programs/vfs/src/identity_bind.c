#include <runtime/identity_manager.h>

#include "identity.h"

syscall_status_t vfs_bind_mount_group(cap_id_t manager, cap_id_t binder, cap_id_t context) {
	struct identity_group_info group;
	syscall_status_t status = identity_find_group(manager, "mount", &group);
	return status == SYSCALL_STATUS_OK ? identity_set_group(binder, context, group.gid) : status;
}
