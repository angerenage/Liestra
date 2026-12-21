#pragma once

#include <stddef.h>
#include <stdint.h>

#include <base/cap.h>
#include <base/syscall.h>

struct loader_loaded_program;
struct process_startup_info;

/* Construct a startup record with the loaded program name followed by RUN arguments. */
syscall_status_t loader_startup_create(const struct loader_loaded_program* program, uint32_t argc,
		const void* argv_data, size_t argv_size, uint32_t capc, const cap_id_t* capv,
		struct process_startup_info** out_startup);
