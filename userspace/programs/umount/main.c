#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <protocol/vfs_admin.h>
#include <system/capability.h>
#include <runtime/vfs.h>
#include <runtime/vfs_admin.h>

#include <mount/access.h>

#define PATH_CAPACITY (CAP_MAX_RESPONSE_SIZE - sizeof(struct vfs_get_mount_response))

static bool unmount_one(struct mount_access* access, const char* target, bool verbose) {
	if (!vfs_absolute_path_valid(target, strlen(target))) {
		fprintf(stderr, "umount: %s: invalid absolute path\n", target);
		return false;
	}
	char path[PATH_CAPACITY];
	bool found = false;
	for (uint64_t index = 0u;; index++) {
		size_t size;
		uint32_t flags;
		uint64_t total;
		struct filesystem_call_result result =
				vfs_get_mount(access->admin.capability, index, path, sizeof(path), &size, &flags, &total);
		if (result.transport_status != SYSCALL_STATUS_OK || result.status != FILESYSTEM_STATUS_OK) {
			fprintf(stderr, "umount: cannot read mount table: %s\n", mount_filesystem_error(result));
			return false;
		}
		if (size == 0u) break;
		if (size == strlen(target) && memcmp(path, target, size) == 0) {
			found = true;
			break;
		}
		if (index == UINT64_MAX) break;
	}
	if (!found) {
		fprintf(stderr, "umount: %s: not mounted\n", target);
		return false;
	}
	struct filesystem_call_result result = vfs_directory_unmount(access->admin.capability, target, strlen(target));
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != FILESYSTEM_STATUS_OK) {
		fprintf(stderr, "umount: %s: %s\n", target, mount_filesystem_error(result));
		return false;
	}
	if (verbose) printf("%s unmounted\n", target);
	return true;
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	if (argc < 0 || (argc != 0 && argv == NULL) || capc != 0u || capv != NULL) return 1;
	bool verbose = false, after_options = false;
	int targets = 0;
	for (int i = 0; i < argc; i++) {
		if (!after_options && (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)) {
			puts("Usage: umount [-v] TARGET...\nUnmount one or more absolute mount targets.");
			return 0;
		}
		if (!after_options && strcmp(argv[i], "--") == 0) {
			after_options = true;
			continue;
		}
		if (!after_options && (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0)) {
			verbose = true;
			continue;
		}
		if (!after_options && argv[i][0] == '-') {
			fprintf(stderr, "umount: invalid argument: %s\n", argv[i]);
			return 1;
		}
		targets++;
	}
	if (targets == 0) {
		fprintf(stderr, "Usage: umount [-v] TARGET...\n");
		return 1;
	}
	struct mount_access access;
	if (!mount_access_open("umount", &access)) return 1;
	bool success = true;
	after_options = false;
	for (int i = 0; i < argc; i++) {
		if (!after_options && strcmp(argv[i], "--") == 0) {
			after_options = true;
			continue;
		}
		if (!after_options && (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0)) continue;
		if (!unmount_one(&access, argv[i], verbose)) success = false;
	}
	mount_access_close(&access);
	return success ? 0 : 1;
}
