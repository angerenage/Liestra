#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#include <base/cap.h>

#include <protocol/device_manager.h>
#include <protocol/device_manager_control.h>
#include <system/capability.h>
#include <system/signal.h>
#include <runtime/context_manager.h>

#include "bootstrap.h"
#include "server.h"
#include "source.h"

static bool release_source(cap_id_t capability, const char* name) {
	if (capability == CAP_ID_INVALID) return true;
	if (cap_drop(capability) == SYSCALL_STATUS_OK) return true;
	printf("device-manager: failed to release %s source\n", name);
	return false;
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	struct device_manager_source_selection selection;
	enum device_manager_source_result selection_result;
	struct device_server server;
	enum dm_driver_catalog_status catalog_status;
	cap_id_t acpi_cap;
	cap_id_t device_tree_cap;
	cap_id_t memory_allocator_cap;
	cap_id_t dma_cap;
	cap_id_t interrupts_cap;
	cap_id_t io_ports_cap;
	cap_id_t unused_cap;

	if (capc != DEVICE_MANAGER_CAPABILITY_COUNT || capv == NULL) return 1;
	acpi_cap = capv[DEVICE_MANAGER_CAPABILITY_ACPI];
	device_tree_cap = capv[DEVICE_MANAGER_CAPABILITY_DEVICE_TREE];
	memory_allocator_cap = capv[DEVICE_MANAGER_CAPABILITY_MEMORY_ALLOCATOR];
	dma_cap = capv[DEVICE_MANAGER_CAPABILITY_DMA];
	interrupts_cap = capv[DEVICE_MANAGER_CAPABILITY_INTERRUPTS];
	io_ports_cap = capv[DEVICE_MANAGER_CAPABILITY_IO_PORTS];
	if (memory_allocator_cap == CAP_ID_INVALID || interrupts_cap == CAP_ID_INVALID) {
		(void)release_source(acpi_cap, "ACPI");
		if (device_tree_cap != acpi_cap) (void)release_source(device_tree_cap, "Device Tree");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		return 1;
	}
	selection_result = device_manager_source_select(argc, argv, acpi_cap, device_tree_cap, &selection);
	if (selection_result != DEVICE_MANAGER_SOURCE_OK) {
		printf("device-manager: firmware source selection failed: %u\n", (unsigned)selection_result);
		(void)release_source(acpi_cap, "ACPI");
		if (device_tree_cap != acpi_cap) (void)release_source(device_tree_cap, "Device Tree");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		return 1;
	}
	unused_cap = selection.source == DEVICE_MANAGER_FIRMWARE_SOURCE_DEVICE_TREE ? acpi_cap : device_tree_cap;
	const char* unused_name = selection.source == DEVICE_MANAGER_FIRMWARE_SOURCE_DEVICE_TREE ? "ACPI" : "Device Tree";
	if (unused_cap != CAP_ID_INVALID && unused_cap != selection.capability &&
			!release_source(unused_cap, unused_name)) {
		(void)release_source(selection.capability, "selected firmware");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		return 1;
	}
	if (!device_server_init(&server)) {
		printf("device-manager: initialization failed\n");
		(void)release_source(selection.capability, "selected firmware");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		return 1;
	}
	cap_id_t context_shadow = CAP_ID_INVALID;
	syscall_status_t context_status = environment_create_context(capv[DEVICE_MANAGER_CAPABILITY_ENVIRONMENT],
			"drivers",
			CONTEXT_DEFAULT_RIGHTS,
			&server.driver_context_cap,
			&context_shadow);
	if (context_shadow != CAP_ID_INVALID) (void)cap_drop(context_shadow);
	if (context_status == SYSCALL_STATUS_OK) {
		context_shadow = CAP_ID_INVALID;
		context_status = environment_create_context(capv[DEVICE_MANAGER_CAPABILITY_ENVIRONMENT],
				"device-admin",
				CONTEXT_DEFAULT_RIGHTS,
				&server.admin_context_cap,
				&context_shadow);
		if (context_shadow != CAP_ID_INVALID) (void)cap_drop(context_shadow);
	}
	(void)cap_drop(capv[DEVICE_MANAGER_CAPABILITY_ENVIRONMENT]);
	if (context_status != SYSCALL_STATUS_OK || server.driver_context_cap == CAP_ID_INVALID ||
			server.admin_context_cap == CAP_ID_INVALID) {
		printf("device-manager: driver context creation failed: %u\n", (unsigned)context_status);
		(void)release_source(selection.capability, "selected firmware");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		device_server_deinit(&server);
		return 1;
	}
	catalog_status = dm_driver_catalog_load(&server.drivers, DM_DRIVER_CATALOG_PATH);
	if (catalog_status != DM_DRIVER_CATALOG_OK) {
		printf("device-manager: driver catalog load failed: %s\n", dm_driver_catalog_status_string(catalog_status));
		(void)release_source(selection.capability, "selected firmware");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		device_server_deinit(&server);
		return 1;
	}
	printf("device-manager: loaded %zu driver declaration(s)\n", server.drivers.driver_count);
	if (!device_server_advertise(&server)) {
		printf("device-manager: control service advertisement failed\n");
		(void)release_source(selection.capability, "selected firmware");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		device_server_deinit(&server);
		return 1;
	}

	char* end = NULL;
	errno = 0;
	unsigned long long init_value = argc > 1 ? strtoull(argv[argc - 1], &end, 10) : 0u;
	process_id_t init_pid = (process_id_t)init_value;
	cap_id_t init_context = CAP_ID_INVALID, init_control = CAP_ID_INVALID;
	struct signal_send_response ready_response;
	if (argc <= 1 || errno != 0 || end == argv[argc - 1] || *end != '\0' ||
			(unsigned long long)init_pid != init_value || init_pid == PROCESS_PID_INVALID ||
			cap_delegate(server.admin_context_cap, init_pid, CONTEXT_FULL_RIGHTS, &init_context) != SYSCALL_STATUS_OK ||
			cap_delegate(server.service_cap, init_pid, DEVICE_MANAGER_CONTROL_RIGHTS, &init_control) !=
					SYSCALL_STATUS_OK ||
			signal_send(capv[DEVICE_MANAGER_CAPABILITY_READY],
					init_context,
					init_control,
					0u,
					0u,
					SIGNAL_SEND_FLAG_NONE,
					&ready_response) != SYSCALL_STATUS_OK) {
		if (init_context != CAP_ID_INVALID) (void)cap_revoke(init_context, 0u);
		if (init_control != CAP_ID_INVALID) (void)cap_revoke(init_control, 0u);
		(void)release_source(selection.capability, "selected firmware");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		device_server_deinit(&server);
		return 1;
	}
	(void)cap_drop(capv[DEVICE_MANAGER_CAPABILITY_READY]);

	printf("device-manager: selected %s firmware\n",
			selection.source == DEVICE_MANAGER_FIRMWARE_SOURCE_DEVICE_TREE ? "Device Tree" : "ACPI");
	if (!device_manager_parser_launch(&server,
				selection.source,
				&selection.capability,
				memory_allocator_cap,
				dma_cap,
				interrupts_cap,
				io_ports_cap)) {
		(void)release_source(selection.capability, "selected firmware");
		(void)release_source(memory_allocator_cap, "memory allocator");
		(void)release_source(dma_cap, "DMA");
		(void)release_source(interrupts_cap, "interrupts");
		(void)release_source(io_ports_cap, "I/O ports");
		device_server_deinit(&server);
		return 1;
	}
	server.memory_allocator_cap = memory_allocator_cap;
	server.dma_cap = dma_cap;
	server.interrupts_cap = interrupts_cap;
	server.io_ports_cap = io_ports_cap;
	int result = device_server_run(&server);
	device_server_deinit(&server);
	return result;
}
