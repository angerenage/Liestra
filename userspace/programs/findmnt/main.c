#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <protocol/vfs_admin.h>
#include <system/capability.h>
#include <runtime/vfs.h>
#include <runtime/vfs_admin.h>

#include <mount/access.h>

#define PATH_CAPACITY (CAP_MAX_RESPONSE_SIZE - sizeof(struct vfs_get_mount_response))

static bool contains_path(const char* mount, size_t length, const char* path) {
	return strncmp(mount, path, length) == 0 && (length == 1u || path[length] == '\0' || path[length] == '/');
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	if (argc < 0 || (argc != 0 && argv == NULL) || capc != 0u || capv != NULL) return 1;
	bool headings = true, exact = false;
	const char* target = NULL;
	for (int i = 0; i < argc; i++) {
		if ((strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)) {
			puts("Usage: findmnt [-l] [-n] [-T PATH | -M PATH]\n"
				 "List mount targets and options, or find the mount containing PATH.");
			return 0;
		}
		if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--list") == 0) continue;
		if (strcmp(argv[i], "-n") == 0 || strcmp(argv[i], "--noheadings") == 0) {
			headings = false;
			continue;
		}
		if (strcmp(argv[i], "-T") == 0 || strcmp(argv[i], "--target") == 0 || strcmp(argv[i], "-M") == 0 ||
				strcmp(argv[i], "--mountpoint") == 0) {
			if (target != NULL || i + 1 == argc) {
				fprintf(stderr, "findmnt: expected one target path\n");
				return 1;
			}
			exact = strcmp(argv[i], "-M") == 0 || strcmp(argv[i], "--mountpoint") == 0;
			target = argv[++i];
			continue;
		}
		fprintf(stderr, "findmnt: invalid argument: %s\n", argv[i]);
		return 1;
	}
	if (target != NULL && !vfs_absolute_path_valid(target, strlen(target))) {
		fprintf(stderr, "findmnt: %s: invalid absolute path\n", target);
		return 1;
	}
	struct mount_access access;
	if (!mount_access_open("findmnt", &access)) return 1;
	char path[PATH_CAPACITY + 1u], best[PATH_CAPACITY + 1u];
	size_t best_size = 0u;
	uint32_t best_flags = 0u;
	bool printed = false, ok = true;
	for (uint64_t index = 0u;; index++) {
		size_t size;
		uint32_t flags;
		uint64_t total;
		struct filesystem_call_result result =
				vfs_get_mount(access.admin.capability, index, path, PATH_CAPACITY, &size, &flags, &total);
		if (result.transport_status != SYSCALL_STATUS_OK || result.status != FILESYSTEM_STATUS_OK) {
			fprintf(stderr, "findmnt: cannot read mount table: %s\n", mount_filesystem_error(result));
			ok = false;
			break;
		}
		if (size == 0u) break;
		path[size] = '\0';
		if (target != NULL) {
			if ((exact ? strcmp(path, target) == 0 : contains_path(path, size, target)) && size > best_size) {
				memcpy(best, path, size + 1u);
				best_size = size;
				best_flags = flags;
			}
		}
		else {
			if (headings && !printed) puts("TARGET OPTIONS");
			printf("%s %s\n", path, flags & VFS_MOUNT_READ_ONLY ? "ro" : "rw");
			printed = true;
		}
		if (index == UINT64_MAX) break;
	}
	if (ok && target != NULL && best_size != 0u) {
		if (headings) puts("TARGET OPTIONS");
		printf("%s %s\n", best, best_flags & VFS_MOUNT_READ_ONLY ? "ro" : "rw");
		printed = true;
	}
	mount_access_close(&access);
	return ok && printed ? 0 : 1;
}
