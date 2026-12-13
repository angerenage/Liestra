#include "device_manager.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#include <base/kernel_resource.h>
#include <base/startup.h>

#include <protocol/device_manager.h>
#include <protocol/terminal.h>
#include <protocol/vfs.h>
#include <system/capability.h>
#include <system/kernel_resource.h>
#include <system/process.h>
#include <runtime/program.h>
#include <runtime/registry.h>
#include <runtime/vfs.h>

#include "arguments.h"
#define DEVICE_MANAGER_FILE_PATH "/boot/device_manager.elf"
#define DEVICE_MANAGER_PROCESS_NAME "device-manager"
#define DEVICE_MANAGER_LOADER_SERVICE "elf64"
#define TERMINAL_PROTOCOL_VERSION_MAJOR 1u
#define TERMINAL_PROTOCOL_VERSION_MINOR 0u
#define VFS_PROTOCOL_VERSION_MAJOR 1u
#define VFS_PROTOCOL_VERSION_MINOR 0u

static bool device_manager_drop_capability(cap_id_t* capability, const char* description) {
	syscall_status_t status;

	if (capability == NULL || *capability == CAP_ID_INVALID) return true;
	status = cap_drop(*capability);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: device manager %s capability drop failed: %u\n", description, (unsigned)status);
		return false;
	}
	*capability = CAP_ID_INVALID;
	return true;
}

static syscall_status_t device_manager_output_stream(
		const struct init_state* init, cap_id_t* out_capability, bool* out_owned) {
	const struct registry_protocol_query query = {
		.namespace_path = TERMINAL_NAMESPACE,
		.protocol = TERMINAL_PROTOCOL_NAME,
		.major = TERMINAL_PROTOCOL_VERSION_MAJOR,
		.minor = TERMINAL_PROTOCOL_VERSION_MINOR,
	};
	struct registry_service_handle terminal = {.capability = CAP_ID_INVALID};
	enum registry_status registry_status;

	if (init == NULL || out_capability == NULL || out_owned == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_capability = CAP_ID_INVALID;
	*out_owned = false;
	registry_status = registry_acquire(&query, TERMINAL_SERVICE_NAME, &terminal).status;
	if (registry_status == REGISTRY_STATUS_OK) {
		*out_capability = terminal.capability;
		*out_owned = true;
		return SYSCALL_STATUS_OK;
	}
	if (registry_status != REGISTRY_STATUS_NOT_FOUND) return SYSCALL_STATUS_FAILED;
	*out_capability = init->serial_stream_cap;
	return SYSCALL_STATUS_OK;
}

static syscall_status_t device_manager_optional_resource(
		const struct init_state* init, enum kernel_resource_type type, cap_id_t* out_cap) {
	syscall_status_t status;

	*out_cap = CAP_ID_INVALID;
	status = kernel_resource_acquire(init->kernel_resources_cap, type, out_cap);
	return status == SYSCALL_STATUS_UNAVAILABLE ? SYSCALL_STATUS_OK : status;
}

enum device_manager_launch_result device_manager_launch(const struct init_state* init, cap_id_t* out_process_cap) {
	static const struct registry_protocol_query vfs_query = {
		.namespace_path = VFS_NAMESPACE,
		.protocol = VFS_PROTOCOL_NAME,
		.major = VFS_PROTOCOL_VERSION_MAJOR,
		.minor = VFS_PROTOCOL_VERSION_MINOR,
	};
	struct registry_service_handle vfs = {.capability = CAP_ID_INVALID};
	struct filesystem_node_handle executable = {.capability = CAP_ID_INVALID};
	struct filesystem_call_result open_result;
	struct program_load_result loaded = {
		.load_cap = CAP_ID_INVALID,
		.process_id = PROCESS_PID_INVALID,
	};
	struct program_run_result running;
	cap_id_t acpi_cap = CAP_ID_INVALID;
	cap_id_t dt_cap = CAP_ID_INVALID;
	cap_id_t dma_cap = CAP_ID_INVALID;
	cap_id_t interrupts_cap = CAP_ID_INVALID;
	cap_id_t io_ports_cap = CAP_ID_INVALID;
	cap_id_t output_cap = CAP_ID_INVALID;
	const char** argv = NULL;
	enum registry_status registry_status;
	syscall_status_t status;
	bool temporary_caps_released = true;
	bool output_cap_owned = false;

	if (init == NULL || out_process_cap == NULL || *out_process_cap != CAP_ID_INVALID)
		return DEVICE_MANAGER_LAUNCH_FAILED;
	registry_status = registry_acquire(&vfs_query, VFS_SERVICE_NAME, &vfs).status;
	if (registry_status == REGISTRY_STATUS_NOT_FOUND) return DEVICE_MANAGER_LAUNCH_UNAVAILABLE;
	if (registry_status != REGISTRY_STATUS_OK) {
		printf("init: device manager VFS acquisition failed: %u\n", (unsigned)registry_status);
		return DEVICE_MANAGER_LAUNCH_FAILED;
	}
	open_result = vfs_open(vfs.capability,
			DEVICE_MANAGER_FILE_PATH,
			sizeof(DEVICE_MANAGER_FILE_PATH) - 1u,
			CAP_READ | CAP_DELEGATE,
			&executable);
	if (open_result.transport_status != SYSCALL_STATUS_OK || open_result.status != FILESYSTEM_STATUS_OK ||
			executable.info.type != FILESYSTEM_NODE_FILE) {
		printf("init: device manager file open failed: transport=%u status=%u\n",
				(unsigned)open_result.transport_status,
				(unsigned)open_result.status);
		status = open_result.transport_status == SYSCALL_STATUS_OK ? SYSCALL_STATUS_FAILED
		                                                           : open_result.transport_status;
	}
	else {
		status = program_load(DEVICE_MANAGER_LOADER_SERVICE,
				executable.capability,
				DEVICE_MANAGER_PROCESS_NAME,
				sizeof(DEVICE_MANAGER_PROCESS_NAME) - 1u,
				&loaded);
	}
	if (!device_manager_drop_capability(&executable.capability, "executable file")) temporary_caps_released = false;
	if (!device_manager_drop_capability(&vfs.capability, "VFS")) temporary_caps_released = false;
	if (status == SYSCALL_STATUS_UNAVAILABLE && temporary_caps_released) return DEVICE_MANAGER_LAUNCH_UNAVAILABLE;
	if (status != SYSCALL_STATUS_OK || !temporary_caps_released) {
		if (status != SYSCALL_STATUS_OK) printf("init: device manager load failed: %u\n", (unsigned)status);
		if (loaded.load_cap != CAP_ID_INVALID) (void)program_cancel(loaded.load_cap);
		return DEVICE_MANAGER_LAUNCH_FAILED;
	}
	status = device_manager_optional_resource(init, KERNEL_RESOURCE_TYPE_ACPI, &acpi_cap);
	if (status == SYSCALL_STATUS_OK)
		status = device_manager_optional_resource(init, KERNEL_RESOURCE_TYPE_DEVICE_TREE, &dt_cap);
	if (status == SYSCALL_STATUS_OK)
		status = device_manager_optional_resource(init, KERNEL_RESOURCE_TYPE_DMA, &dma_cap);
	if (status == SYSCALL_STATUS_OK)
		status = kernel_resource_acquire(init->kernel_resources_cap, KERNEL_RESOURCE_TYPE_INTERRUPTS, &interrupts_cap);
#if defined(__x86_64__)
	if (status == SYSCALL_STATUS_OK)
		status = device_manager_optional_resource(init, KERNEL_RESOURCE_TYPE_IO_PORTS, &io_ports_cap);
#endif
	if (status == SYSCALL_STATUS_OK && !init_arguments_vector(init, &argv)) status = SYSCALL_STATUS_FAILED;
	if (status == SYSCALL_STATUS_OK) status = device_manager_output_stream(init, &output_cap, &output_cap_owned);
	if (status == SYSCALL_STATUS_OK) {
		const struct program_capability_argument capv[PROCESS_STARTUP_CAP_COUNT + DEVICE_MANAGER_CAPABILITY_COUNT] = {
			[PROCESS_STARTUP_CAP_STDIN] =
					{
						.capability = CAP_ID_INVALID,
					},
			[PROCESS_STARTUP_CAP_STDOUT] =
					{
						.capability = output_cap,
						.rights = CAP_CALL | CAP_WRITE,
					},
			[PROCESS_STARTUP_CAP_STDERR] =
					{
						.capability = output_cap,
						.rights = CAP_CALL | CAP_WRITE,
					},
			[PROCESS_STARTUP_CAP_REGISTRY_PUBLICATION] =
					{
						.capability = registry_get_publication_capability(),
						.rights = REGISTRY_PUBLICATION_RIGHTS | CAP_DELEGATE,
					},
			[PROCESS_STARTUP_CAP_COUNT + DEVICE_MANAGER_CAPABILITY_ACPI] =
					{
						.capability = acpi_cap,
						.rights = CAP_CALL | CAP_READ | CAP_MANAGE | CAP_DELEGATE,
					},
			[PROCESS_STARTUP_CAP_COUNT + DEVICE_MANAGER_CAPABILITY_DEVICE_TREE] =
					{
						.capability = dt_cap,
						.rights = CAP_CALL | CAP_READ | CAP_DELEGATE,
					},
			[PROCESS_STARTUP_CAP_COUNT + DEVICE_MANAGER_CAPABILITY_MEMORY_ALLOCATOR] =
					{
						.capability = init->memory_allocator_cap,
						.rights = DEVICE_MANAGER_MEMORY_ALLOCATOR_CAP_RIGHTS,
					},
			[PROCESS_STARTUP_CAP_COUNT + DEVICE_MANAGER_CAPABILITY_DMA] =
					{
						.capability = dma_cap,
						.rights = dma_cap == CAP_ID_INVALID ? 0u : DEVICE_MANAGER_DMA_CAP_RIGHTS,
					},
			[PROCESS_STARTUP_CAP_COUNT + DEVICE_MANAGER_CAPABILITY_INTERRUPTS] =
					{
						.capability = interrupts_cap,
						.rights = DEVICE_MANAGER_INTERRUPTS_CAP_RIGHTS,
					},
			[PROCESS_STARTUP_CAP_COUNT + DEVICE_MANAGER_CAPABILITY_IO_PORTS] = {
				.capability = io_ports_cap,
				.rights = io_ports_cap == CAP_ID_INVALID ? 0u : DEVICE_PARSER_IO_PORTS_CAP_RIGHTS,
			},
		};
		status = program_run(
				&loaded, init->argc, argv, PROCESS_STARTUP_CAP_COUNT + DEVICE_MANAGER_CAPABILITY_COUNT, capv, &running);
	}
	free(argv);
	if (output_cap_owned && !device_manager_drop_capability(&output_cap, "terminal output"))
		temporary_caps_released = false;
	if (!device_manager_drop_capability(&acpi_cap, "ACPI provider")) temporary_caps_released = false;
	if (!device_manager_drop_capability(&dt_cap, "Device Tree provider")) temporary_caps_released = false;
	if (!device_manager_drop_capability(&dma_cap, "DMA")) temporary_caps_released = false;
	if (!device_manager_drop_capability(&interrupts_cap, "interrupts")) temporary_caps_released = false;
	if (!device_manager_drop_capability(&io_ports_cap, "I/O ports")) temporary_caps_released = false;
	if (status != SYSCALL_STATUS_OK) {
		printf("init: device manager start failed: %u\n", (unsigned)status);
		(void)program_cancel(loaded.load_cap);
		return DEVICE_MANAGER_LAUNCH_FAILED;
	}
	if (!device_manager_drop_capability(&running.thread_cap, "thread")) temporary_caps_released = false;
	if (!temporary_caps_released) {
		(void)process_kill(running.process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		(void)process_wait(running.process_cap, NULL);
		return DEVICE_MANAGER_LAUNCH_FAILED;
	}
	*out_process_cap = running.process_cap;
	return DEVICE_MANAGER_LAUNCH_SUCCESS;
}
