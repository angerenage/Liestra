#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <protocol/filesystem.h>
#include <protocol/vfs_admin.h>
#include <system/capability.h>
#include <runtime/vfs.h>
#include <runtime/vfs_admin.h>

#include <mount/access.h>

static bool set_options(const char* options, bool* read_only, bool* explicit_write) {
	const char* start = options;
	while (*start != '\0') {
		const char* end = strchr(start, ',');
		size_t length = end == NULL ? strlen(start) : (size_t)(end - start);
		if (length == 2u && memcmp(start, "ro", 2u) == 0) {
			*read_only = true;
			*explicit_write = false;
		}
		else if (length == 2u && memcmp(start, "rw", 2u) == 0) {
			*read_only = false;
			*explicit_write = true;
		}
		else return false;
		if (end == NULL) return true;
		start = end + 1u;
		if (*start == '\0') return false;
	}
	return false;
}

static bool mount_filesystem(struct mount_access* access, const char* name, const char* path, bool read_only,
		bool explicit_write, bool verbose) {
	const struct registry_protocol_query query = {
		.namespace_path = FILESYSTEM_NAMESPACE,
		.protocol = FILESYSTEM_PROTOCOL_NAME,
		.major = 1u,
	};
	struct registry_service_handle fs = {.capability = CAP_ID_INVALID};
	cap_id_t root = CAP_ID_INVALID;
	bool success = false;
	if (!vfs_absolute_path_valid(path, strlen(path))) {
		fprintf(stderr, "mount: %s: invalid absolute path\n", path);
		return false;
	}
	if (!mount_registry_ok(registry_acquire_in_context(access->context, &query, name, &fs))) {
		fprintf(stderr, "mount: %s: filesystem service unavailable\n", name);
		return false;
	}
	if ((fs.info.rights & CAP_WRITE) == 0u) {
		if (explicit_write) {
			fprintf(stderr, "mount: %s: filesystem is read-only\n", name);
			goto done;
		}
		read_only = true;
	}
	cap_rights_t rights = CAP_CALL | CAP_READ | CAP_DELEGATE | (read_only ? 0u : CAP_WRITE);
	if (cap_delegate(fs.capability, access->admin.owner, rights, &root) != SYSCALL_STATUS_OK) {
		fprintf(stderr, "mount: %s: cannot delegate filesystem to VFS\n", name);
		goto done;
	}
	struct filesystem_call_result result = vfs_directory_mount(
			access->admin.capability, path, strlen(path), root, read_only ? VFS_MOUNT_READ_ONLY : 0u);
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != FILESYSTEM_STATUS_OK) {
		fprintf(stderr, "mount: %s: %s\n", path, mount_filesystem_error(result));
		goto done;
	}
	root = CAP_ID_INVALID;
	success = true;
	if (verbose) printf("%s on %s (%s)\n", name, path, read_only ? "ro" : "rw");
done:
	if (root != CAP_ID_INVALID) (void)cap_revoke(root, 0u);
	if (fs.capability != CAP_ID_INVALID) (void)cap_drop(fs.capability);
	return success;
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	if (argc < 0 || (argc != 0 && argv == NULL) || capc != 0u || capv != NULL) return 1;
	bool read_only = false, explicit_write = false, verbose = false, after_options = false;
	const char* operands[2] = {NULL, NULL};
	size_t count = 0u;
	for (int i = 0; i < argc; i++) {
		const char* arg = argv[i];
		if (!after_options && (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0)) {
			puts("Usage: mount [-r|-w] [-v] [-o ro|rw] SOURCE TARGET\n"
				 "SOURCE is a filesystem service name; TARGET is an absolute path.");
			return 0;
		}
		if (!after_options && strcmp(arg, "--") == 0) {
			after_options = true;
			continue;
		}
		if (!after_options && (strcmp(arg, "-r") == 0 || strcmp(arg, "--read-only") == 0)) {
			read_only = true;
			explicit_write = false;
			continue;
		}
		if (!after_options && (strcmp(arg, "-w") == 0 || strcmp(arg, "--read-write") == 0)) {
			read_only = false;
			explicit_write = true;
			continue;
		}
		if (!after_options && (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0)) {
			verbose = true;
			continue;
		}
		if (!after_options && (strcmp(arg, "-o") == 0 || strcmp(arg, "--options") == 0)) {
			if (++i == argc || !set_options(argv[i], &read_only, &explicit_write)) {
				fprintf(stderr, "mount: unsupported or missing mount options\n");
				return 1;
			}
			continue;
		}
		if (!after_options && arg[0] == '-' && arg[1] != '-' && arg[1] != '\0') {
			bool valid = true;
			for (size_t j = 1u; arg[j] != '\0'; j++) {
				if (arg[j] == 'r') {
					read_only = true;
					explicit_write = false;
				}
				else if (arg[j] == 'w') {
					read_only = false;
					explicit_write = true;
				}
				else if (arg[j] == 'v') verbose = true;
				else {
					valid = false;
					break;
				}
			}
			if (valid) continue;
		}
		if ((!after_options && arg[0] == '-') || count == 2u) {
			fprintf(stderr, "mount: invalid argument: %s\n", arg);
			return 1;
		}
		operands[count++] = arg;
	}
	if (count != 2u) {
		fprintf(stderr, "Usage: mount [-r|-w] [-v] [-o ro|rw] SOURCE TARGET\n");
		return 1;
	}
	struct mount_access access;
	if (!mount_access_open("mount", &access)) return 1;
	bool success = mount_filesystem(&access, operands[0], operands[1], read_only, explicit_write, verbose);
	mount_access_close(&access);
	return success ? 0 : 1;
}
