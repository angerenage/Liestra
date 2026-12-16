#pragma once

#include <base/cap.h>
#include <base/syscall.h>

struct vfs_identity_arguments {
	process_id_t init;
	cap_id_t context;
	cap_id_t request;
	cap_id_t reply;
};

syscall_status_t vfs_bind_mount_group(cap_id_t manager, cap_id_t binder, cap_id_t context);
syscall_status_t vfs_start_identity_worker(cap_id_t self, const struct vfs_identity_arguments* args);
