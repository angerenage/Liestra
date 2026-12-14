#include <stdlib.h>

#include <system/capability.h>
#include <runtime/vfs.h>

#include "configuration.h"

static bool succeeded(struct filesystem_call_result result) {
	return result.transport_status == SYSCALL_STATUS_OK && result.status == FILESYSTEM_STATUS_OK;
}

syscall_status_t identity_configuration_load(cap_id_t directory, struct identity_policy** out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = NULL;

	static const char name[] = "identities.yaml";
	struct filesystem_node_handle node = {0};
	if (!succeeded(vfs_directory_open(directory, name, sizeof(name) - 1u, CAP_CALL | CAP_READ, &node)))
		return SYSCALL_STATUS_UNAVAILABLE;

	syscall_status_t status = SYSCALL_STATUS_BAD_ARGUMENT;
	uint8_t* data = NULL;
	if (node.info.type != FILESYSTEM_NODE_FILE || node.info.size == 0u || node.info.size > IDENTITY_CONFIG_MAX_SIZE)
		goto done;

	size_t size = (size_t)node.info.size;
	data = malloc(size);
	status = SYSCALL_STATUS_FAILED;
	if (data == NULL) goto done;

	for (size_t offset = 0u; offset < size;) {
		size_t read = 0u;
		if (!succeeded(filesystem_file_read(node.capability, offset, data + offset, size - offset, &read)) ||
				read == 0u || read > size - offset)
			goto done;
		offset += read;
	}

	/* Admin writes via atomic rename. Reject a file that changed size during read. */
	struct filesystem_node_info info;
	if (!succeeded(filesystem_file_info(node.capability, &info)) || info.size != size) goto done;
	status = identity_configuration_parse(data, size, out);

done:
	free(data);
	(void)cap_drop(node.capability);
	return status;
}
