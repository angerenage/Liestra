#include <errno.h>
#include <stdlib.h>

#include "server.h"

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	char* end;
	unsigned long long parsed_pid;
	if (argc != 1 || argv == NULL || argv[0] == NULL || argv[0][0] == '-' ||
			capc != CONTEXT_MANAGER_STARTUP_CAPABILITY_COUNT || capv == NULL ||
			capv[CONTEXT_MANAGER_STARTUP_ROOT_DOMAIN] == CAP_ID_INVALID ||
			capv[CONTEXT_MANAGER_STARTUP_READY] == CAP_ID_INVALID ||
			capv[CONTEXT_MANAGER_STARTUP_SHADOW_ALLOCATOR] == CAP_ID_INVALID)
		return 1;
	errno = 0;
	parsed_pid = strtoull(argv[0], &end, 10);
	if (errno != 0 || end == argv[0] || *end != '\0' || parsed_pid == PROCESS_PID_INVALID) return 1;
	return context_manager_server_run((process_id_t)parsed_pid,
			capv[CONTEXT_MANAGER_STARTUP_ROOT_DOMAIN],
			capv[CONTEXT_MANAGER_STARTUP_READY],
			capv[CONTEXT_MANAGER_STARTUP_SHADOW_ALLOCATOR]);
}
