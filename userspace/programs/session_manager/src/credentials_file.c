#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "credentials.h"

static bool path_valid(const char* path) {
	if (path == NULL) return false;

	const char* end = memchr(path, '\0', SESSION_CONFIG_PATH_MAX + 1u);
	if (end == NULL || end == path || *path == '/' || end[-1] == '/') return false;

	const char* part = path;
	for (const char* p = path;; p++) {
		if (*p != '/' && *p != '\0') continue;

		size_t len = (size_t)(p - part);
		if (len == 0u || (len == 1u && part[0] == '.') || (len == 2u && part[0] == '.' && part[1] == '.')) return false;

		if (*p == '\0') return true;
		part = p + 1;
	}
}

syscall_status_t session_credentials_load(const char* path, struct session_credentials** out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = NULL;

	if (!path_valid(path)) return SYSCALL_STATUS_BAD_ARGUMENT;

	char absolute[SESSION_CONFIG_PATH_MAX + 2u] = "/";
	memcpy(absolute + 1u, path, strlen(path) + 1u);

	FILE* f = fopen(absolute, "rb");
	if (f == NULL) return SYSCALL_STATUS_UNAVAILABLE;

	syscall_status_t status = SYSCALL_STATUS_BAD_ARGUMENT;
	uint8_t* data = NULL;

	if (fseek(f, 0l, SEEK_END) != 0) goto done;

	long length = ftell(f);
	if (length <= 0 || (unsigned long)length > SESSION_CONFIG_MAX_SIZE || fseek(f, 0l, SEEK_SET) != 0) goto done;
	data = malloc((size_t)length);

	status = SYSCALL_STATUS_FAILED;
	if (data == NULL || fread(data, 1u, (size_t)length, f) != (size_t)length || ferror(f) ||
			fseek(f, 0l, SEEK_END) != 0 || ftell(f) != length)
		goto done;
	status = session_credentials_parse(data, (size_t)length, out);

done:
	free(data);
	if (fclose(f) != 0 && status == SYSCALL_STATUS_OK) {
		free(*out);
		*out = NULL;
		status = SYSCALL_STATUS_FAILED;
	}
	return status;
}
