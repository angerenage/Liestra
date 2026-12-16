#pragma once

/*
 * Mount-aware virtual-filesystem capability protocol.
 *
 * The vfs service provides one absolute global namespace. Files use the raw
 * filesystem file protocol; opened directories use the VFS-directory protocol
 * below so mount topology remains private to the VFS.
 *
 * Current specification version: 1.0-beta
 */

#include <protocol/filesystem.h>

#define VFS_NAMESPACE "fs"
#define VFS_PROTOCOL_NAME "vfs"
#define VFS_SERVICE_NAME "root"

/* Bootstrap: init PID in argv[0]; ready payload contains the VFS context grant.
 * After identity configuration, init signals a delegated binder and manager PID;
 * VFS replies with that binder ID, the bind status and manager PID. */
enum vfs_startup_capability {
	VFS_STARTUP_ENVIRONMENT = 0u,
	VFS_STARTUP_READY,
	VFS_STARTUP_IDENTITY_REQUEST,
	VFS_STARTUP_IDENTITY_REPLY,
	VFS_STARTUP_CAPABILITY_COUNT,
};

enum vfs_op {
	VFS_OP_OPEN = 0u,
	VFS_OP_CREATE_FILE = 1u,
	VFS_OP_CREATE_DIRECTORY = 2u,
	VFS_OP_REMOVE = 3u,
	VFS_OP_RENAME = 4u,
};

/* Followed by path_size bytes containing one normalized absolute path. */
struct vfs_open_request {
	struct filesystem_request_header header;
	uint32_t path_size;
	cap_rights_t rights;
	uint8_t path[];
};

/* Followed by path_size bytes containing one normalized absolute path. */
struct vfs_path_request {
	struct filesystem_request_header header;
	uint32_t path_size;
	uint8_t path[];
};

/* Followed by old_path_size bytes and then new_path_size bytes. */
struct vfs_rename_request {
	struct filesystem_request_header header;
	uint32_t old_path_size;
	uint32_t new_path_size;
	uint32_t reserved;
	uint8_t paths[];
};

enum vfs_directory_op {
	VFS_DIRECTORY_OP_INFO = 0u,
	VFS_DIRECTORY_OP_ENUMERATE = 1u,
	VFS_DIRECTORY_OP_OPEN = 4u,
	VFS_DIRECTORY_OP_CREATE_FILE = 5u,
	VFS_DIRECTORY_OP_CREATE_DIRECTORY = 6u,
	VFS_DIRECTORY_OP_REMOVE = 7u,
	VFS_DIRECTORY_OP_RENAME = 8u,
	VFS_DIRECTORY_OP_REMOVE_DEFERRED = 9u,
	VFS_DIRECTORY_OP_SYNC = 10u,
};

/*
 * Namespace reads require CAP_CALL | CAP_READ, mutations require CAP_CALL |
 * CAP_WRITE. Mount management uses the separate VFS administration protocol.
 *
 * OPEN, creation, REMOVE, REMOVE_DEFERRED, and RENAME use the corresponding raw-filesystem
 * request structures, but resolve their normalized relative paths through the
 * VFS directory. This preserves mount traversal without exposing the
 * directory's absolute namespace path. SYNC commits deferred removals on the
 * directory's backing filesystem. Requested child rights cannot exceed
 * the directory capability's rights. Path operations on a directory detached
 * by removal or unmount return FILESYSTEM_STATUS_BUSY.
 *
 * Namespace paths are normalized absolute paths. '/' names the global root;
 * all other paths use the raw-filesystem component rules. RENAME across mount
 * boundaries returns FILESYSTEM_STATUS_CROSS_FILESYSTEM. A second mount on the
 * same target returns FILESYSTEM_STATUS_ALREADY_EXISTS, and VFS-directory
 * enumeration has the same numeric-offset and mutation semantics as
 * raw-directory enumeration. Malformed framing, invalid sizes, and nonzero
 * reserved fields return SYSCALL_STATUS_BAD_ARGUMENT; missing capability rights
 * return SYSCALL_STATUS_DENIED. The raw-filesystem response and syscall-status
 * conventions otherwise apply unchanged.
 */
