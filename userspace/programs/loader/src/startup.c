#include "startup.h"

#include <stdlib.h>
#include <string.h>

#include <base/startup.h>
#include <base/thread.h>

#include "load.h"

static bool argv_payload_valid(uint32_t argc, const void* data, size_t size) {
	const uint8_t* cursor = data;
	const uint8_t* end;
	if (argc == 0u) return size == 0u;
	if (data == NULL || size == 0u || argc > size) return false;
	end = cursor + size;
	for (uint32_t i = 0u; i < argc; i++) {
		while (cursor < end && *cursor != 0u) cursor++;
		if (cursor == end) return false;
		cursor++;
	}
	return cursor == end;
}

syscall_status_t loader_startup_create(const struct loader_loaded_program* program, uint32_t argc,
		const void* argv_data, size_t argv_size, uint32_t capc, const cap_id_t* capv,
		struct process_startup_info** out_startup) {
	struct process_startup_info* startup;
	size_t capability_size;
	size_t name_size;
	size_t startup_size;
	if (program == NULL || program->name == NULL || out_startup == NULL || program->started || argc == UINT32_MAX ||
			!argv_payload_valid(argc, argv_data, argv_size) || (capc != 0u && capv == NULL) ||
			capc < PROCESS_STARTUP_CAP_COUNT || capc > (THREAD_START_ARG_MAX_SIZE - sizeof(*startup)) / sizeof(*capv))
		return SYSCALL_STATUS_BAD_ARGUMENT;
	capability_size = (size_t)capc * sizeof(*capv);
	name_size = strlen(program->name) + 1u;
	if (name_size > THREAD_START_ARG_MAX_SIZE - sizeof(*startup) - capability_size ||
			argv_size > THREAD_START_ARG_MAX_SIZE - sizeof(*startup) - capability_size - name_size)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_startup = NULL;
	startup_size = sizeof(*startup) + capability_size + name_size + argv_size;
	startup = malloc(startup_size);
	if (startup == NULL) return SYSCALL_STATUS_FAILED;
	*startup = (struct process_startup_info){
		.size = (uint32_t)startup_size,
		.heap_base = program->heap_base,
		.heap_size = program->heap_size,
		.memory_allocator_cap = program->memory_allocator_cap,
		.registry_cap = program->registry_cap,
		.context_cap = program->context_cap,
		.capc = capc,
		.capv_offset = (uint32_t)sizeof(*startup),
		.argc = argc + 1u,
		.argv_offset = (uint32_t)(sizeof(*startup) + capability_size),
		.argv_size = (uint32_t)(name_size + argv_size),
	};
	if (capability_size != 0u) memcpy(startup + 1, capv, capability_size);
	uint8_t* argument_data = (uint8_t*)(startup + 1) + capability_size;
	memcpy(argument_data, program->name, name_size);
	if (argv_size != 0u) memcpy(argument_data + name_size, argv_data, argv_size);
	*out_startup = startup;
	return SYSCALL_STATUS_OK;
}
