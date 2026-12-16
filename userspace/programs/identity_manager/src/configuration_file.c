#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "configuration.h"

syscall_status_t identity_configuration_read_file(const char* name, uint8_t** out, size_t* out_size) {
	char path[IDENTITY_CONFIG_PATH_MAX + 2u] = "/";
	memcpy(path + 1u, name, strlen(name) + 1u);
	FILE* file = fopen(path, "rb");
	if (file == NULL) return SYSCALL_STATUS_UNAVAILABLE;

	syscall_status_t status = SYSCALL_STATUS_BAD_ARGUMENT;
	uint8_t* data = NULL;

	if (fseek(file, 0l, SEEK_END) != 0) goto done;

	long length = ftell(file);
	if (length <= 0l || (unsigned long)length > IDENTITY_CONFIG_MAX_SIZE || fseek(file, 0l, SEEK_SET) != 0) goto done;

	data = malloc((size_t)length);
	status = SYSCALL_STATUS_FAILED;
	if (data == NULL || fread(data, 1u, (size_t)length, file) != (size_t)length || ferror(file)) goto done;

	/* Reject a file that changed size during the read. */
	if (fseek(file, 0l, SEEK_END) != 0 || ftell(file) != length) goto done;

	*out = data;
	*out_size = (size_t)length;
	data = NULL;
	status = SYSCALL_STATUS_OK;

done:
	free(data);
	if (fclose(file) != 0 && status == SYSCALL_STATUS_OK) {
		free(*out);
		*out = NULL;
		*out_size = 0u;
		status = SYSCALL_STATUS_FAILED;
	}
	return status;
}
