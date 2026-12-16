#include "identity.h"

#include <runtime/identity_manager.h>

syscall_status_t init_bind_root_group(cap_id_t public_cap, cap_id_t binder_cap, cap_id_t context) {
	struct identity_group_info group;
	syscall_status_t status = identity_find_group(public_cap, "root", &group);
	if (status != SYSCALL_STATUS_OK) return status;
	return identity_set_group(binder_cap, context, group.gid);
}

syscall_status_t init_reload_system_identities(cap_id_t admin_cap) {
	return identity_reload(admin_cap, "etc/identities.yaml");
}
