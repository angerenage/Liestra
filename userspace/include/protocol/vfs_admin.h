#pragma once

/*
 * Virtual-filesystem administration protocol.
 *
 * The VFS administration service manages the global mount namespace. It
 * installs, replaces and removes filesystem mounts, including the atomic
 * replacement of the root filesystem while retaining bootfs at /boot.
 * The service is advertised in the mount context. File and directory
 * operations use the separate VFS namespace protocol.
 *
 * Current specification version: 1.0-beta
 */

#include <protocol/filesystem.h>

#define VFS_ADMIN_NAMESPACE "fs"
#define VFS_ADMIN_PROTOCOL_NAME "vfs-admin"
#define VFS_ADMIN_SERVICE_NAME "root"
#define VFS_ADMIN_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_MANAGE | CAP_DELEGATE))

enum vfs_admin_op {
	VFS_ADMIN_OP_MOUNT = 0u,
	VFS_ADMIN_OP_UNMOUNT,
	VFS_ADMIN_OP_REPLACE_ROOT,
	VFS_ADMIN_OP_REPLACE_MOUNT,
	VFS_ADMIN_OP_GET_MOUNT,
};

enum vfs_mount_flag {
	VFS_MOUNT_READ_ONLY = 1u << 0,
};

/* Followed by path_size bytes containing one normalized absolute path. */
struct vfs_mount_request {
	struct filesystem_request_header header;
	uint32_t path_size;
	uint32_t flags;
	cap_id_t root_capability;
	uint8_t path[];
};

/* Read one mount by index. The returned path is not NUL-terminated. */
struct vfs_get_mount_request {
	struct filesystem_request_header header;
	uint64_t index;
};

struct vfs_get_mount_response {
	struct filesystem_response_header header;
	uint64_t total;
	uint32_t path_size;
	uint32_t flags;
	uint8_t path[];
};

/* Atomically replace / and retain the prior boot provider at /boot. */
struct vfs_replace_root_request {
	struct filesystem_request_header header;
	uint32_t root_flags;
	uint32_t reserved;
	cap_id_t root_capability;
	cap_id_t boot_capability;
};

/*
 * MOUNT, REPLACE_MOUNT, and UNMOUNT select a
 * normalized absolute path. root_capability is a raw root-directory capability
 * already delegated to the VFS process. A mount may overlay an existing
 * directory or create a synthetic final path component below an existing
 * directory. Replacement requires an exact existing mount and atomically
 * exchanges its root while preserving nested mounts. The VFS retains the root
 * only when installation succeeds and drops it on unmount. Covered contents
 * reappear afterward. Existing node capabilities remain valid, and nested
 * mounts make their ancestor mount busy. A mounted directory reports
 * FILESYSTEM_NODE_MOUNT_POINT in its metadata.
 *
 * GET_MOUNT returns one target path and its effective flags, or an empty path
 * when index is beyond the current total. Index order can change as mounts
 * change; no snapshot is implied. It requires CAP_CALL | CAP_MANAGE.
 *
 * REPLACE_ROOT atomically replaces the sole root mount and installs a supplied
 * boot directory at /boot. Both capabilities must already target the VFS.
 * Validation and allocation complete before the old root is released. Repeating
 * a committed request with the same capabilities and flags succeeds.
 */
