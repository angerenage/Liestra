#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <base/cap.h>
#include <base/framebuffer.h>

#include <system/capability.h>
#include <system/framebuffer.h>
#include <system/memory.h>
#include <system/signal.h>

#include <terminal/startup.h>

#include "server.h"
#include "terminal.h"

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	struct framebuffer_info_response info;
	struct framebuffer_map_response mapping = {.mapping_cap = CAP_ID_INVALID};
	struct terminal* terminal = NULL;
	cap_id_t framebuffer_cap;
	cap_id_t ready;
	process_id_t init;
	bool starting = true;
	syscall_status_t status;
	int result = 1;

	if (argc != 2 || argv == NULL || argv[1] == NULL || argv[1][0] == '-' || capv == NULL ||
			capc != TERMINAL_STARTUP_CAPABILITY_COUNT || capv[TERMINAL_STARTUP_FRAMEBUFFER] == CAP_ID_INVALID ||
			capv[TERMINAL_STARTUP_READY] == CAP_ID_INVALID) {
		printf("terminal: invalid startup arguments\n");
		return 1;
	}
	char* end;
	errno = 0;
	unsigned long long value = strtoull(argv[1], &end, 10);
	init = (process_id_t)value;
	if (errno != 0 || end == argv[1] || *end != '\0' || (unsigned long long)init != value ||
			init == PROCESS_PID_INVALID)
		return 1;
	framebuffer_cap = capv[TERMINAL_STARTUP_FRAMEBUFFER];
	ready = capv[TERMINAL_STARTUP_READY];
	status = framebuffer_get_info(framebuffer_cap, &info);
	if (status != SYSCALL_STATUS_OK) {
		printf("terminal: framebuffer query failed: %u\n", (unsigned)status);
		goto cleanup;
	}
	status = framebuffer_map(framebuffer_cap, &mapping);
	if (status != SYSCALL_STATUS_OK) {
		printf("terminal: framebuffer mapping failed: %u\n", (unsigned)status);
		goto cleanup;
	}
	if (mapping.data_offset > mapping.mapping_size || info.size > mapping.mapping_size - mapping.data_offset) {
		printf("terminal: invalid framebuffer mapping\n");
		goto cleanup;
	}
	terminal = terminal_create((volatile uint8_t*)mapping.address + mapping.data_offset, &info);
	if (terminal == NULL) {
		printf("terminal: initialization failed\n");
		goto cleanup;
	}
	status = cap_drop(framebuffer_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("terminal: framebuffer capability drop failed: %u\n", (unsigned)status);
		goto cleanup;
	}
	framebuffer_cap = CAP_ID_INVALID;
	starting = false;
	result = terminal_server_run(terminal, init, ready);

cleanup:
	if (starting) {
		struct signal_send_response response;
		(void)signal_send(ready, CAP_ID_INVALID, 0u, 0u, 0u, SIGNAL_SEND_FLAG_NONE, &response);
	}
	(void)cap_drop(ready);
	terminal_destroy(terminal);
	if (mapping.mapping_cap != CAP_ID_INVALID && mapping_unmap(mapping.mapping_cap) != SYSCALL_STATUS_OK) result = 1;
	if (framebuffer_cap != CAP_ID_INVALID && cap_drop(framebuffer_cap) != SYSCALL_STATUS_OK) result = 1;
	return result;
}
