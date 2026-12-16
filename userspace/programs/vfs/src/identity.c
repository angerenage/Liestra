#include "identity.h"

#include <system/capability.h>
#include <system/process.h>
#include <system/signal.h>
#include <runtime/identity_manager.h>
#include <runtime/registry.h>

static void bind_mount_group(void* opaque) {
	const struct vfs_identity_arguments args = *(const struct vfs_identity_arguments*)opaque;
	const struct registry_protocol_query query = {
		.namespace_path = IDENTITY_MANAGER_NAMESPACE,
		.protocol = IDENTITY_MANAGER_PROTOCOL_NAME,
		.major = 1u,
	};
	cap_id_t activity = CAP_ID_INVALID;
	uint64_t watch, counter;
	if (signal_create(&activity) != SYSCALL_STATUS_OK) process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	struct registry_call_result result = registry_watch(&query, activity, &watch, &counter);
	if (result.status != REGISTRY_STATUS_OK || result.transport_status != SYSCALL_STATUS_OK)
		process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);

	for (;;) {
		struct signal_message command;
		if (signal_wait(args.request, &command) != SYSCALL_STATUS_OK || command.sender != args.init ||
				command.payload.args[0] == CAP_ID_INVALID)
			process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		cap_id_t binder = command.payload.args[0];
		struct registry_service_handle manager = {.capability = CAP_ID_INVALID};
		for (;;) {
			result = registry_acquire(&query, IDENTITY_MANAGER_SERVICE_NAME, &manager);
			if (result.status == REGISTRY_STATUS_OK && result.transport_status == SYSCALL_STATUS_OK) {
				if (manager.owner == command.payload.args[1]) break;
				(void)cap_drop(manager.capability);
				manager.capability = CAP_ID_INVALID;
			}
			else if (result.status != REGISTRY_STATUS_NOT_FOUND || result.transport_status != SYSCALL_STATUS_OK)
				process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
			struct signal_message event;
			if (signal_wait(activity, &event) != SYSCALL_STATUS_OK)
				process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		}

		syscall_status_t status = vfs_bind_mount_group(manager.capability, binder, args.context);
		(void)cap_drop(manager.capability);
		(void)cap_drop(binder);
		struct signal_send_response response;
		if (signal_send(args.reply, binder, status, command.payload.args[1], 0u, SIGNAL_SEND_FLAG_NONE, &response) !=
				SYSCALL_STATUS_OK)
			process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	}
}

syscall_status_t vfs_start_identity_worker(cap_id_t self, const struct vfs_identity_arguments* args) {
	return process_spawn_detached_thread(self, (uintptr_t)bind_mount_group, args, sizeof(*args), NULL, 0u);
}
