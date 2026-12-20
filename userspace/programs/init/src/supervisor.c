#include "supervisor.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <protocol/context_manager.h>
#include <protocol/device_manager_control.h>
#include <protocol/filesystem.h>
#include <protocol/loader.h>
#include <protocol/login.h>
#include <protocol/text_input.h>
#include <protocol/tty_session.h>
#include <protocol/vfs.h>
#include <system/capability.h>
#include <system/channel.h>
#include <system/display.h>
#include <system/kernel_resource.h>
#include <system/process.h>
#include <system/signal.h>
#include <system/thread.h>
#include <system/time.h>
#include <runtime/context.h>
#include <runtime/device_manager.h>
#include <runtime/program.h>
#include <runtime/registry.h>
#include <runtime/vfs.h>
#include <runtime/vfs_admin.h>

#include <terminal/protocol.h>

#include "configuration.h"
#include "device_manager.h"
#include "identity.h"
#include "launcher.h"
#include "output_stream.h"
#include "root_pivot.h"
#include "session.h"
#include "supervisor_policy.h"
#include "terminal.h"

#define BOOTFS_SERVICE_NAME "boot"
#define VFS_PROTOCOL_VERSION_MAJOR 1u
#define VFS_PROTOCOL_VERSION_MINOR 0u
#define FILESYSTEM_PROTOCOL_VERSION_MAJOR 1u
#define FILESYSTEM_PROTOCOL_VERSION_MINOR 0u
#define DEVICE_MANAGER_PROTOCOL_VERSION_MAJOR 1u
#define DEVICE_MANAGER_PROTOCOL_VERSION_MINOR 0u
#define TEXT_INPUT_LAYOUT_OPTION "text_input.layout"
#define TEXT_INPUT_LAYOUT_QWERTY "qwerty"
#define TEXT_INPUT_LAYOUT_AZERTY "azerty"
#define TEXT_INPUT_QWERTY_PATH "/etc/keyboard_qwerty.xml"
#define TEXT_INPUT_AZERTY_PATH "/etc/keyboard_azerty.xml"
#define SYSTEM_CONFIGURATION_PATH "/boot/system.yaml"
#define DRIVER_CATALOG_PATH "/etc/drivers.yaml"
#define SUPERVISOR_CONTROL_OBJECT_ID 1u
#define INIT_ERROR_PREFIX "\x1b[31minit:\x1b[0m "

static process_id_t supervisor_pid = PROCESS_PID_INVALID;

enum supervised_process_state {
	SUPERVISED_PROCESS_STOPPED = 0u,
	SUPERVISED_PROCESS_STARTING,
	SUPERVISED_PROCESS_RUNNING,
	SUPERVISED_PROCESS_BACKOFF,
	SUPERVISED_PROCESS_DISABLED,
};

struct supervised_process {
	const char* description;
	enum supervised_process_state state;
	uint64_t generation;
	struct supervisor_restart_policy restart;
	cap_id_t process_cap;
};

static void terminate_process_dependents(
		struct supervised_process processes[SUPERVISED_PROCESS_COUNT], enum supervised_process_id provider) {
	uint64_t mask = supervisor_dependent_mask(provider);
	for (enum supervised_process_id id = SUPERVISED_REGISTRY; id < SUPERVISED_PROCESS_COUNT; id++) {
		if ((mask & (1ull << id)) != 0u && processes[id].state == SUPERVISED_PROCESS_RUNNING)
			(void)process_kill(processes[id].process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	}
}

static void reset_context_manager(struct init_state* init) {
	(void)context_set_capability(CAP_ID_INVALID);
	if (init->input_context_cap != CAP_ID_INVALID) (void)cap_drop(init->input_context_cap);
	if (init->context_manager_cap != CAP_ID_INVALID) (void)cap_drop(init->context_manager_cap);
	if (init->host_environment_cap != CAP_ID_INVALID) (void)cap_drop(init->host_environment_cap);
	if (init->host_shadow_cap != CAP_ID_INVALID) (void)cap_drop(init->host_shadow_cap);
	if (init->initial_shadow_cap != CAP_ID_INVALID) (void)cap_drop(init->initial_shadow_cap);
	init->context_manager_cap = CAP_ID_INVALID;
	init->context_manager_pid = PROCESS_PID_INVALID;
	init->host_environment_cap = CAP_ID_INVALID;
	init->host_shadow_cap = CAP_ID_INVALID;
	init->initial_shadow_cap = CAP_ID_INVALID;
	init->input_context_cap = CAP_ID_INVALID;
}

static void reset_identity_manager(struct init_state* init) {
	if (init->identity_public_cap != CAP_ID_INVALID) (void)cap_drop(init->identity_public_cap);
	if (init->identity_admin_cap != CAP_ID_INVALID) (void)cap_drop(init->identity_admin_cap);
	if (init->identity_binder_cap != CAP_ID_INVALID) (void)cap_drop(init->identity_binder_cap);
	init->identity_public_cap = CAP_ID_INVALID;
	init->identity_admin_cap = CAP_ID_INVALID;
	init->identity_binder_cap = CAP_ID_INVALID;
}

enum supervisor_event_op {
	SUPERVISOR_EVENT_PROCESS_EXIT = 0u,
	SUPERVISOR_EVENT_RETRY,
	SUPERVISOR_EVENT_MONITOR_RETRY,
	SUPERVISOR_EVENT_WORKER_FAILED,
	SUPERVISOR_EVENT_REGISTRY_CHANGE,
};

struct supervisor_event {
	enum supervisor_event_op op;
	enum supervised_process_id process;
	uint64_t generation;
	syscall_status_t wait_status;
	uintptr_t exit_code;
};

struct process_monitor_argument {
	cap_id_t process_cap;
	cap_id_t control_cap;
	enum supervised_process_id process;
	uint64_t generation;
};

struct process_retry_argument {
	cap_id_t control_cap;
	enum supervised_process_id process;
	uint64_t generation;
	size_t delay_ms;
	enum supervisor_event_op op;
};

struct registry_monitor_argument {
	cap_id_t registry_activity;
	cap_id_t control_cap;
};

static void monitor_process(void* opaque) {
	const struct process_monitor_argument* argument = opaque;
	struct supervisor_event event = {
		.op = SUPERVISOR_EVENT_PROCESS_EXIT,
		.process = argument->process,
		.generation = argument->generation,
		.exit_code = PROCESS_EXIT_SYSTEM_UNKNOWN,
	};

	event.wait_status = process_wait(argument->process_cap, &event.exit_code);
	thread_exit(cap_call(argument->control_cap, &event, sizeof(event), NULL, 0u, NULL) == SYSCALL_STATUS_OK ? 0u : 1u);
}

static void retry_process(void* opaque) {
	const struct process_retry_argument* argument = opaque;
	struct supervisor_event event = {
		.op = argument->op,
		.process = argument->process,
		.generation = argument->generation,
	};
	syscall_status_t status;

	do {
		status = sleep_ms(argument->delay_ms);
	} while (status == SYSCALL_STATUS_INTERRUPTED);
	if (status != SYSCALL_STATUS_OK) {
		event.op = SUPERVISOR_EVENT_WORKER_FAILED;
		event.wait_status = status;
	}
	thread_exit(cap_call(argument->control_cap, &event, sizeof(event), NULL, 0u, NULL) == SYSCALL_STATUS_OK ? 0u : 1u);
}

static void monitor_registry(void* opaque) {
	const struct registry_monitor_argument* argument = opaque;
	const struct supervisor_event event = {.op = SUPERVISOR_EVENT_REGISTRY_CHANGE};
	struct signal_message message;

	for (;;) {
		if (signal_wait(argument->registry_activity, &message) != SYSCALL_STATUS_OK) thread_exit(1u);
		if (cap_call(argument->control_cap, &event, sizeof(event), NULL, 0u, NULL) != SYSCALL_STATUS_OK)
			thread_exit(1u);
	}
}

static bool spawn_worker(cap_id_t self_cap, uintptr_t entry, const void* argument, size_t argument_size) {
	return process_spawn_detached_thread(self_cap, entry, argument, argument_size, NULL, 0u) == SYSCALL_STATUS_OK;
}

static void process_begin_launch(struct supervised_process* process) {
	process->generation++;
	if (process->generation == 0u) process->generation = 1u;
	process->state = SUPERVISED_PROCESS_STARTING;
	process->restart.started_ns = 0u;
	process->process_cap = CAP_ID_INVALID;
}

static bool process_spawn_monitor(
		struct supervised_process* process, enum supervised_process_id id, cap_id_t self_cap, cap_id_t control_cap) {
	const struct process_monitor_argument argument = {
		.process_cap = process->process_cap,
		.control_cap = control_cap,
		.process = id,
		.generation = process->generation,
	};

	return process->process_cap != CAP_ID_INVALID &&
	       spawn_worker(self_cap, (uintptr_t)monitor_process, &argument, sizeof(argument));
}

static bool process_started(struct supervised_process* process, enum supervised_process_id id, cap_id_t self_cap,
		cap_id_t control_cap, cap_id_t process_cap) {
	process->process_cap = process_cap;
	if (process_set_guardian(process_cap) != SYSCALL_STATUS_OK ||
			!process_spawn_monitor(process, id, self_cap, control_cap)) {
		if (process_cap != CAP_ID_INVALID) {
			(void)process_kill(process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
			(void)process_wait(process_cap, NULL);
		}
		process->process_cap = CAP_ID_INVALID;
		return false;
	}
	process->state = SUPERVISED_PROCESS_RUNNING;
	uint64_t now = 0u;
	(void)monotonic_time_ns(&now);
	supervisor_restart_started(&process->restart, now);
	return true;
}

static bool process_schedule_event(struct supervised_process* process, enum supervised_process_id id, cap_id_t self_cap,
		cap_id_t control_cap, enum supervisor_event_op op, size_t delay_ms) {
	const struct process_retry_argument argument = {
		.control_cap = control_cap,
		.process = id,
		.generation = process->generation,
		.delay_ms = delay_ms,
		.op = op,
	};

	return spawn_worker(self_cap, (uintptr_t)retry_process, &argument, sizeof(argument));
}

static void process_record_runtime(struct supervised_process* process) {
	uint64_t now = 0u;
	(void)monotonic_time_ns(&now);
	supervisor_restart_stopped(&process->restart, now);
}

static bool process_schedule_restart(
		struct supervised_process* process, enum supervised_process_id id, cap_id_t self_cap, cap_id_t control_cap) {
	size_t delay;
	if (!supervisor_service_restart_next(id, &process->restart, &delay)) {
		printf(INIT_ERROR_PREFIX "%s exceeded %u consecutive restart attempts\n",
				process->description,
				SUPERVISOR_RESTART_LIMIT);
		return false;
	}
	process->state = SUPERVISED_PROCESS_BACKOFF;
	printf(INIT_ERROR_PREFIX "restarting %s in %llu ms\n", process->description, (unsigned long long)delay);
	return process_schedule_event(process, id, self_cap, control_cap, SUPERVISOR_EVENT_RETRY, delay);
}

static bool process_finish_launch(struct supervised_process* process, enum supervised_process_id id, cap_id_t self_cap,
		cap_id_t control_cap, bool launched, cap_id_t process_cap) {
	if (launched && process_started(process, id, self_cap, control_cap, process_cap)) return true;
	if (!launched && process_cap != CAP_ID_INVALID) {
		(void)process_kill(process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		(void)process_wait(process_cap, NULL);
	}
	return process_schedule_restart(process, id, self_cap, control_cap);
}

enum vfs_readiness {
	VFS_READINESS_WAIT,
	VFS_READINESS_READY,
	VFS_READINESS_FAILED,
};

enum bootfs_mount_readiness {
	BOOTFS_MOUNT_WAIT,
	BOOTFS_MOUNT_READY,
	BOOTFS_MOUNT_FAILED,
};

#define TTY_SESSION_PROTOCOL_VERSION_MAJOR 1u
#define TTY_SESSION_PROTOCOL_VERSION_MINOR 0u
#define TEXT_INPUT_PROTOCOL_VERSION_MAJOR 1u

static enum vfs_readiness check_vfs_readiness(const struct registry_service_selector* selector) {
	const struct registry_protocol_query query = {
		.namespace_path = VFS_NAMESPACE,
		.protocol = VFS_PROTOCOL_NAME,
		.major = VFS_PROTOCOL_VERSION_MAJOR,
		.minor = VFS_PROTOCOL_VERSION_MINOR,
	};
	struct registry_service_handle service = {.capability = CAP_ID_INVALID};
	struct filesystem_node_handle root = {.capability = CAP_ID_INVALID};
	struct filesystem_call_result result;
	enum registry_status registry_status;
	syscall_status_t cleanup_status = SYSCALL_STATUS_OK;

	(void)selector;
	registry_status = registry_acquire(&query, VFS_SERVICE_NAME, &service).status;
	if (registry_status == REGISTRY_STATUS_NOT_FOUND) return VFS_READINESS_WAIT;
	if (registry_status != REGISTRY_STATUS_OK) {
		printf("init: VFS readiness acquisition failed: %u\n", (unsigned)registry_status);
		return VFS_READINESS_FAILED;
	}
	result = vfs_open(service.capability, "/", 1u, CAP_READ, &root);
	if (root.capability != CAP_ID_INVALID && cap_drop(root.capability) != SYSCALL_STATUS_OK)
		cleanup_status = SYSCALL_STATUS_FAILED;
	if (cap_drop(service.capability) != SYSCALL_STATUS_OK) cleanup_status = SYSCALL_STATUS_FAILED;
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != FILESYSTEM_STATUS_OK ||
			root.info.type != FILESYSTEM_NODE_DIRECTORY || cleanup_status != SYSCALL_STATUS_OK) {
		printf("init: VFS readiness check failed: transport=%u status=%u\n",
				(unsigned)result.transport_status,
				(unsigned)result.status);
		return VFS_READINESS_FAILED;
	}
	return VFS_READINESS_READY;
}

static bool launch_bootfs(const struct init_state* init, cap_id_t* out_process_cap) {
	struct program_capability_argument arguments[2];
	cap_id_t modules_cap = CAP_ID_INVALID;
	syscall_status_t status;
	bool launched;

	status = kernel_resource_acquire(init->kernel_resources_cap, KERNEL_RESOURCE_TYPE_MODULES, &modules_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: bootfs modules provider acquisition failed: %u\n", (unsigned)status);
		return false;
	}
	arguments[0] = (struct program_capability_argument){.capability = modules_cap, .rights = CAP_CALL | CAP_READ};
	arguments[1] = (struct program_capability_argument){
		.capability = init->vfs_mount_context_cap, .rights = CONTEXT_DEFAULT_RIGHTS
	};
	launched = bootstrap_launch(init, "bootfs.elf", "bootfs", 0u, NULL, 2u, arguments, out_process_cap);
	status = cap_drop(modules_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: bootfs modules provider capability drop failed: %u\n", (unsigned)status);
		return false;
	}
	return launched;
}

static bool launch_time_service(const struct init_state* init, const char* timezone, cap_id_t* out_process_cap) {
	struct program_capability_argument argument;
	cap_id_t boot_time = CAP_ID_INVALID;
	const char* argv[] = {timezone};
	bool launched;

	if (timezone == NULL || timezone[0] == '\0') return false;
	if (kernel_resource_acquire(init->kernel_resources_cap, KERNEL_RESOURCE_TYPE_BOOT_TIME, &boot_time) !=
			SYSCALL_STATUS_OK)
		return false;
	argument = (struct program_capability_argument){.capability = boot_time, .rights = CAP_CALL | CAP_READ};
	launched = installed_launch(init, "time.elf", "time", 1u, argv, 1u, &argument, out_process_cap);
	return cap_drop(boot_time) == SYSCALL_STATUS_OK && launched;
}

static bool launch_terminal(struct init_state* init, bool* out_launched, cap_id_t* out_process_cap) {
	cap_id_t framebuffer_cap = CAP_ID_INVALID;
	syscall_status_t status;
	bool launched;

	if (out_launched == NULL || out_process_cap == NULL || *out_process_cap != CAP_ID_INVALID) return false;
	*out_launched = false;

	status = kernel_resource_acquire(init->kernel_resources_cap, KERNEL_RESOURCE_TYPE_FRAMEBUFFER, &framebuffer_cap);
	if (status == SYSCALL_STATUS_UNAVAILABLE) return true;
	if (status != SYSCALL_STATUS_OK) {
		printf("init: framebuffer acquisition failed: %u\n", (unsigned)status);
		return false;
	}

	launched = bootstrap_launch_terminal(init, framebuffer_cap, out_process_cap);
	if (launched) *out_launched = true;

	status = cap_drop(framebuffer_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: framebuffer capability drop failed: %u\n", (unsigned)status);
		return false;
	}

	return launched;
}

static bool use_terminal_output(const struct init_state* init) {
	cap_id_t output = CAP_ID_INVALID;
	if (init->terminal_cap == CAP_ID_INVALID || init->terminal_pid == PROCESS_PID_INVALID ||
			cap_delegate(init->terminal_cap, supervisor_pid, TERMINAL_OUTPUT_RIGHTS, &output) != SYSCALL_STATUS_OK)
		return false;
	if (output_stream_set_sink(output, init->terminal_pid, PROCESS_PID_INVALID) != SYSCALL_STATUS_OK) {
		(void)cap_drop(output);
		return false;
	}
	return true;
}

static bool launch_login(const struct init_state* init, cap_id_t* out_process_cap) {
	const struct registry_protocol_query query = {
		.namespace_path = TTY_SESSION_NAMESPACE,
		.protocol = TTY_SESSION_PROTOCOL_NAME,
		.major = TTY_SESSION_PROTOCOL_VERSION_MAJOR,
		.minor = TTY_SESSION_PROTOCOL_VERSION_MINOR,
	};
	if (init->session_manager_cap == CAP_ID_INVALID || init->session_manager_pid == PROCESS_PID_INVALID ||
			init->identity_public_cap == CAP_ID_INVALID)
		return false;

	cap_id_t owner = CAP_ID_INVALID;
	struct registry_call_result grant = registry_grant(
			supervisor_pid, &query, TTY_SESSION_SERVICE_NAME, TTY_SESSION_OWNER_RIGHTS | CAP_DELEGATE, &owner);
	if (grant.transport_status != SYSCALL_STATUS_OK || grant.status != REGISTRY_STATUS_OK) return false;

	char manager_pid[32];
	bool launched = false;
	if (snprintf(manager_pid, sizeof(manager_pid), "%llu", (unsigned long long)init->session_manager_pid) > 0) {
		const char* arguments[] = {manager_pid};
		const struct program_capability_argument caps[LOGIN_STARTUP_CAPABILITY_COUNT] = {
			[LOGIN_STARTUP_SESSION_MANAGER] =
					{.capability = init->session_manager_cap, .rights = LOGIN_SESSION_MANAGER_RIGHTS},
			[LOGIN_STARTUP_TTY_OWNER] = {.capability = owner, .rights = TTY_SESSION_OWNER_RIGHTS},
			[LOGIN_STARTUP_IDENTITY_MANAGER] = {
				.capability = init->identity_public_cap, .rights = LOGIN_IDENTITY_RIGHTS
			},
		};
		launched = installed_launch_interactive(
				init, "login.elf", "login", 1u, arguments, LOGIN_STARTUP_CAPABILITY_COUNT, caps, out_process_cap);
	}

	if (cap_drop(owner) != SYSCALL_STATUS_OK) return false;
	return launched;
}

static bool use_tty_output(process_id_t terminal_pid) {
	const struct registry_protocol_query query = {
		.namespace_path = TTY_SESSION_NAMESPACE,
		.protocol = TTY_SESSION_PROTOCOL_NAME,
		.major = TTY_SESSION_PROTOCOL_VERSION_MAJOR,
		.minor = TTY_SESSION_PROTOCOL_VERSION_MINOR,
	};
	struct registry_service_handle tty = {.capability = CAP_ID_INVALID};
	struct registry_call_result result = registry_acquire(&query, TTY_SESSION_SERVICE_NAME, &tty);
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != REGISTRY_STATUS_OK ||
			tty.owner == PROCESS_PID_INVALID) {
		if (tty.capability != CAP_ID_INVALID) (void)cap_drop(tty.capability);
		return false;
	}

	cap_id_t output = CAP_ID_INVALID;
	result = registry_grant(supervisor_pid, &query, TTY_SESSION_SERVICE_NAME, CAP_CALL | CAP_WRITE, &output);
	(void)cap_drop(tty.capability);
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != REGISTRY_STATUS_OK) return false;
	if (output_stream_set_sink(output, terminal_pid, tty.owner) != SYSCALL_STATUS_OK) {
		(void)cap_drop(output);
		return false;
	}

	return output_stream_wait_retired() == SYSCALL_STATUS_OK;
}

static enum bootfs_mount_readiness mount_bootfs(
		const struct registry_service_selector* selector, cap_id_t context, bool at_root) {
	const struct registry_protocol_query vfs_query = {
		.namespace_path = VFS_ADMIN_NAMESPACE,
		.protocol = VFS_ADMIN_PROTOCOL_NAME,
		.major = VFS_PROTOCOL_VERSION_MAJOR,
		.minor = VFS_PROTOCOL_VERSION_MINOR,
	};
	const struct registry_protocol_query bootfs_query = {
		.namespace_path = FILESYSTEM_NAMESPACE,
		.protocol = FILESYSTEM_PROTOCOL_NAME,
		.major = FILESYSTEM_PROTOCOL_VERSION_MAJOR,
		.minor = FILESYSTEM_PROTOCOL_VERSION_MINOR,
	};
	struct registry_service_handle vfs_service = {.capability = CAP_ID_INVALID};
	struct registry_service_handle bootfs_service = {.capability = CAP_ID_INVALID};
	struct filesystem_node_handle module_root = {.capability = CAP_ID_INVALID};
	struct filesystem_call_result result;
	enum registry_status registry_status;
	cap_id_t delegated_root = CAP_ID_INVALID;
	syscall_status_t status;
	bool cleanup_ok = true;
	bool mounted = false;

	(void)selector;
	registry_status = registry_acquire_in_context(context, &vfs_query, VFS_ADMIN_SERVICE_NAME, &vfs_service).status;
	if (registry_status != REGISTRY_STATUS_OK) {
		printf("init: VFS acquisition for bootfs mount failed: %u\n", (unsigned)registry_status);
		return BOOTFS_MOUNT_FAILED;
	}
	registry_status = registry_acquire_in_context(context, &bootfs_query, BOOTFS_SERVICE_NAME, &bootfs_service).status;
	if (registry_status == REGISTRY_STATUS_NOT_FOUND) {
		if (cap_drop(vfs_service.capability) != SYSCALL_STATUS_OK) return BOOTFS_MOUNT_FAILED;
		return BOOTFS_MOUNT_WAIT;
	}
	if (registry_status != REGISTRY_STATUS_OK) {
		printf("init: bootfs acquisition failed: %u\n", (unsigned)registry_status);
		goto cleanup;
	}
	if (!at_root) {
		result = filesystem_directory_open(
				bootfs_service.capability, "boot", sizeof("boot") - 1u, CAP_READ | CAP_DELEGATE, &module_root);
		if (result.transport_status != SYSCALL_STATUS_OK || result.status != FILESYSTEM_STATUS_OK ||
				module_root.info.type != FILESYSTEM_NODE_DIRECTORY) {
			printf("init: bootfs module-directory acquisition failed: transport=%u status=%u\n",
					(unsigned)result.transport_status,
					(unsigned)result.status);
			goto cleanup;
		}
	}
	status = cap_delegate(at_root ? bootfs_service.capability : module_root.capability,
			vfs_service.owner,
			CAP_CALL | CAP_READ | CAP_DELEGATE,
			&delegated_root);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: bootfs root delegation failed: %u\n", (unsigned)status);
		goto cleanup;
	}
	const char* mount_path = at_root ? "/" : "/boot";
	result = vfs_directory_unmount(vfs_service.capability, mount_path, strlen(mount_path));
	if (result.transport_status != SYSCALL_STATUS_OK ||
			(result.status != FILESYSTEM_STATUS_OK && result.status != FILESYSTEM_STATUS_NOT_FOUND)) {
		printf("init: old bootfs mount removal failed: transport=%u status=%u\n",
				(unsigned)result.transport_status,
				(unsigned)result.status);
		goto cleanup;
	}
	result = vfs_directory_mount(
			vfs_service.capability, mount_path, strlen(mount_path), delegated_root, VFS_MOUNT_READ_ONLY);
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != FILESYSTEM_STATUS_OK) {
		printf("init: bootfs mount failed: transport=%u status=%u\n",
				(unsigned)result.transport_status,
				(unsigned)result.status);
		goto cleanup;
	}
	mounted = true;

cleanup:
	if (!mounted && delegated_root != CAP_ID_INVALID && cap_revoke(delegated_root, 0u) != SYSCALL_STATUS_OK)
		cleanup_ok = false;
	if (module_root.capability != CAP_ID_INVALID && cap_drop(module_root.capability) != SYSCALL_STATUS_OK)
		cleanup_ok = false;
	if (bootfs_service.capability != CAP_ID_INVALID && cap_drop(bootfs_service.capability) != SYSCALL_STATUS_OK)
		cleanup_ok = false;
	if (vfs_service.capability != CAP_ID_INVALID && cap_drop(vfs_service.capability) != SYSCALL_STATUS_OK)
		cleanup_ok = false;
	if (!mounted || !cleanup_ok) return BOOTFS_MOUNT_FAILED;
	printf("init: mounted bootfs at %s\n", at_root ? "/" : "/boot");
	return BOOTFS_MOUNT_READY;
}

static bool text_input_layout_override(const struct init_state* init, const char** out_path) {
	static const char prefix[] = TEXT_INPUT_LAYOUT_OPTION "=";
	const char* selected = NULL;
	const char* argument;

	if (init == NULL || out_path == NULL) return false;
	*out_path = NULL;
	argument = init->argv_data;
	for (uint32_t index = 0u; index < init->argc; index++) {
		if (strcmp(argument, TEXT_INPUT_LAYOUT_OPTION) == 0) return false;
		if (strncmp(argument, prefix, sizeof(prefix) - 1u) == 0) {
			if (selected != NULL) return false;
			selected = argument + sizeof(prefix) - 1u;
		}
		argument += strlen(argument) + 1u;
	}
	if (selected == NULL) return true;
	if (strcmp(selected, TEXT_INPUT_LAYOUT_QWERTY) == 0) {
		*out_path = TEXT_INPUT_QWERTY_PATH;
		return true;
	}
	if (strcmp(selected, TEXT_INPUT_LAYOUT_AZERTY) == 0) {
		*out_path = TEXT_INPUT_AZERTY_PATH;
		return true;
	}
	return false;
}

static bool load_system_configuration(struct init_configuration* configuration) {
	const struct registry_protocol_query query = {
		.namespace_path = VFS_NAMESPACE,
		.protocol = VFS_PROTOCOL_NAME,
		.major = VFS_PROTOCOL_VERSION_MAJOR,
		.minor = VFS_PROTOCOL_VERSION_MINOR,
	};
	struct registry_service_handle service = {.capability = CAP_ID_INVALID};
	enum registry_status registry_status;
	enum init_configuration_status configuration_status;
	syscall_status_t status;
	bool success = true;

	registry_status = registry_acquire(&query, VFS_SERVICE_NAME, &service).status;
	if (registry_status != REGISTRY_STATUS_OK) {
		printf("init: VFS acquisition for system configuration failed: %u\n", (unsigned)registry_status);
		return false;
	}
	configuration_status = init_configuration_load(service.capability, SYSTEM_CONFIGURATION_PATH, configuration);
	status = cap_drop(service.capability);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: VFS capability drop after system configuration failed: %u\n", (unsigned)status);
		success = false;
	}
	if (configuration_status != INIT_CONFIGURATION_OK) {
		printf("init: system configuration load failed: %s\n", init_configuration_status_string(configuration_status));
		success = false;
	}
	return success;
}

enum configured_mount_readiness {
	CONFIGURED_MOUNTS_WAIT,
	CONFIGURED_MOUNTS_READY,
	CONFIGURED_MOUNTS_FAILED,
};

enum configured_mount_state {
	CONFIGURED_MOUNT_PENDING,
	CONFIGURED_MOUNT_ACTIVE,
	CONFIGURED_MOUNT_STALE,
};

struct configured_mount_binding {
	enum configured_mount_state state;
	process_id_t provider;
};

enum configured_mount_health {
	CONFIGURED_MOUNT_HEALTH_READY,
	CONFIGURED_MOUNT_HEALTH_CHANGED,
	CONFIGURED_MOUNT_HEALTH_FAILED,
};

enum driver_catalog_readiness {
	DRIVER_CATALOG_WAIT,
	DRIVER_CATALOG_READY,
	DRIVER_CATALOG_FAILED,
};

static enum driver_catalog_readiness update_driver_catalog(void) {
	const struct registry_protocol_query query = {
		.namespace_path = DEVICE_MANAGER_NAMESPACE,
		.protocol = DEVICE_MANAGER_PROTOCOL_NAME,
		.major = DEVICE_MANAGER_PROTOCOL_VERSION_MAJOR,
		.minor = DEVICE_MANAGER_PROTOCOL_VERSION_MINOR,
	};
	struct device_manager_update_catalog_response response;
	cap_id_t control = CAP_ID_INVALID;
	struct registry_call_result result = registry_grant(
			supervisor_pid, &query, DEVICE_MANAGER_SERVICE_NAME, DEVICE_MANAGER_CONTROL_RIGHTS, &control);
	if (result.status == REGISTRY_STATUS_NOT_FOUND) return DRIVER_CATALOG_WAIT;
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != REGISTRY_STATUS_OK) {
		printf("init: device-manager control acquisition failed: transport=%u status=%u\n",
				(unsigned)result.transport_status,
				(unsigned)result.status);
		return DRIVER_CATALOG_FAILED;
	}
	syscall_status_t status =
			device_manager_update_catalog(control, DRIVER_CATALOG_PATH, sizeof(DRIVER_CATALOG_PATH) - 1u, &response);
	if (cap_drop(control) != SYSCALL_STATUS_OK) return DRIVER_CATALOG_FAILED;
	if (status != SYSCALL_STATUS_OK) {
		printf("init: device-manager catalog update call failed: %u\n", (unsigned)status);
		return DRIVER_CATALOG_FAILED;
	}
	if (response.status != DEVICE_MANAGER_CATALOG_UPDATE_OK) {
		printf("init: driver catalog update failed: %u\n", (unsigned)response.status);
		return DRIVER_CATALOG_FAILED;
	}
	printf("init: activated driver catalog generation %llu with %llu declaration(s)\n",
			(unsigned long long)response.catalog.generation,
			(unsigned long long)response.catalog.driver_count);
	return DRIVER_CATALOG_READY;
}

static enum configured_mount_readiness mount_configured_filesystems(const struct init_configuration* configuration,
		struct configured_mount_binding* bindings, cap_id_t vfs_mount_context, bool* bootfs_at_root) {
	const struct registry_protocol_query vfs_query = {
		.namespace_path = VFS_ADMIN_NAMESPACE,
		.protocol = VFS_ADMIN_PROTOCOL_NAME,
		.major = VFS_PROTOCOL_VERSION_MAJOR,
		.minor = VFS_PROTOCOL_VERSION_MINOR,
	};
	const struct registry_protocol_query filesystem_query = {
		.namespace_path = FILESYSTEM_NAMESPACE,
		.protocol = FILESYSTEM_PROTOCOL_NAME,
		.major = FILESYSTEM_PROTOCOL_VERSION_MAJOR,
		.minor = FILESYSTEM_PROTOCOL_VERSION_MINOR,
	};
	struct registry_service_handle vfs = {.capability = CAP_ID_INVALID};
	bool waiting = false;
	if (bootfs_at_root == NULL ||
			registry_acquire_in_context(vfs_mount_context, &vfs_query, VFS_ADMIN_SERVICE_NAME, &vfs).status !=
					REGISTRY_STATUS_OK)
		return CONFIGURED_MOUNTS_FAILED;
	for (size_t order = 0u; order < 2u; order++) {
		for (size_t index = 0u; index < configuration->mount_count; index++) {
			bool root_mount = strcmp(configuration->mounts[index].mount_point, "/") == 0;
			if ((order == 0u) != root_mount) continue;
			if (bindings[index].state == CONFIGURED_MOUNT_ACTIVE) continue;
			const struct init_mount_configuration* mount = &configuration->mounts[index];
			bool replacing = bindings[index].state == CONFIGURED_MOUNT_STALE;
			struct registry_service_handle filesystem = {.capability = CAP_ID_INVALID};
			struct registry_call_result acquire =
					registry_acquire_in_context(vfs_mount_context, &filesystem_query, mount->service, &filesystem);
			if (acquire.status == REGISTRY_STATUS_NOT_FOUND) {
				waiting = true;
				continue;
			}
			if (acquire.status != REGISTRY_STATUS_OK) {
				printf("init: filesystem %s acquisition failed: %u\n", mount->service, (unsigned)acquire.status);
				(void)cap_drop(vfs.capability);
				return CONFIGURED_MOUNTS_FAILED;
			}
			bool read_only = mount->read_only || (filesystem.info.rights & CAP_WRITE) == 0u;
			cap_rights_t rights = CAP_CALL | CAP_READ | CAP_DELEGATE;
			if (!read_only) rights |= CAP_WRITE;
			cap_id_t delegated = CAP_ID_INVALID;
			syscall_status_t status = cap_delegate(filesystem.capability, vfs.owner, rights, &delegated);
			struct filesystem_call_result result = {.status = FILESYSTEM_STATUS_NONE, .transport_status = status};
			bool delegated_consumed = false;
			if (status == SYSCALL_STATUS_OK && root_mount && !replacing) {
				delegated_consumed = true;
				if (init_root_pivot(&vfs, vfs_mount_context, delegated, read_only ? VFS_MOUNT_READ_ONLY : 0u))
					result = (struct filesystem_call_result){
						.status = FILESYSTEM_STATUS_OK,
						.transport_status = SYSCALL_STATUS_OK,
					};
				else result.transport_status = SYSCALL_STATUS_FAILED;
			}
			else if (status == SYSCALL_STATUS_OK) {
				if (replacing)
					result = vfs_directory_replace_mount(vfs.capability,
							mount->mount_point,
							strlen(mount->mount_point),
							delegated,
							read_only ? VFS_MOUNT_READ_ONLY : 0u);
				else
					result = vfs_directory_mount(vfs.capability,
							mount->mount_point,
							strlen(mount->mount_point),
							delegated,
							read_only ? VFS_MOUNT_READ_ONLY : 0u);
			}
			if (result.transport_status != SYSCALL_STATUS_OK || result.status != FILESYSTEM_STATUS_OK) {
				if (!delegated_consumed && delegated != CAP_ID_INVALID) (void)cap_revoke(delegated, 0u);
				(void)cap_drop(filesystem.capability);
				(void)cap_drop(vfs.capability);
				printf("init: mounting filesystem %s at %s failed: transport=%u status=%u\n",
						mount->service,
						mount->mount_point,
						(unsigned)result.transport_status,
						(unsigned)result.status);
				return CONFIGURED_MOUNTS_FAILED;
			}
			if (cap_drop(filesystem.capability) != SYSCALL_STATUS_OK) {
				(void)cap_drop(vfs.capability);
				return CONFIGURED_MOUNTS_FAILED;
			}
			bindings[index] = (struct configured_mount_binding){
				.state = CONFIGURED_MOUNT_ACTIVE,
				.provider = filesystem.owner,
			};
			if (root_mount && !replacing) *bootfs_at_root = false;
			printf("init: %s filesystem %s at %s%s\n",
					replacing ? "replaced" : "mounted",
					mount->service,
					mount->mount_point,
					read_only ? " read-only" : "");
		}
		if (order == 0u) {
			for (size_t index = 0u; index < configuration->mount_count; index++) {
				if (strcmp(configuration->mounts[index].mount_point, "/") == 0 &&
						bindings[index].state != CONFIGURED_MOUNT_ACTIVE) {
					(void)cap_drop(vfs.capability);
					return CONFIGURED_MOUNTS_WAIT;
				}
			}
		}
	}
	if (cap_drop(vfs.capability) != SYSCALL_STATUS_OK) return CONFIGURED_MOUNTS_FAILED;
	return waiting ? CONFIGURED_MOUNTS_WAIT : CONFIGURED_MOUNTS_READY;
}

static enum configured_mount_health check_configured_mounts(const struct init_configuration* configuration,
		struct configured_mount_binding* bindings, cap_id_t vfs_mount_context) {
	const struct registry_protocol_query query = {
		.namespace_path = FILESYSTEM_NAMESPACE,
		.protocol = FILESYSTEM_PROTOCOL_NAME,
		.major = FILESYSTEM_PROTOCOL_VERSION_MAJOR,
		.minor = FILESYSTEM_PROTOCOL_VERSION_MINOR,
	};
	bool changed = false;
	for (size_t index = 0u; index < configuration->mount_count; index++) {
		if (bindings[index].state != CONFIGURED_MOUNT_ACTIVE) continue;
		struct registry_service_handle filesystem = {.capability = CAP_ID_INVALID};
		struct registry_call_result result = registry_acquire_in_context(
				vfs_mount_context, &query, configuration->mounts[index].service, &filesystem);
		if (result.transport_status != SYSCALL_STATUS_OK) return CONFIGURED_MOUNT_HEALTH_FAILED;
		if (result.status == REGISTRY_STATUS_NOT_FOUND) {
			bindings[index].state = CONFIGURED_MOUNT_STALE;
			bindings[index].provider = PROCESS_PID_INVALID;
			changed = true;
			printf("init: filesystem %s at %s is unavailable, waiting for replacement\n",
					configuration->mounts[index].service,
					configuration->mounts[index].mount_point);
			continue;
		}
		if (result.status != REGISTRY_STATUS_OK) return CONFIGURED_MOUNT_HEALTH_FAILED;
		if (filesystem.owner != bindings[index].provider) {
			bindings[index].state = CONFIGURED_MOUNT_STALE;
			bindings[index].provider = PROCESS_PID_INVALID;
			changed = true;
			printf("init: filesystem %s at %s changed provider, replacing mount\n",
					configuration->mounts[index].service,
					configuration->mounts[index].mount_point);
		}
		if (cap_drop(filesystem.capability) != SYSCALL_STATUS_OK) return CONFIGURED_MOUNT_HEALTH_FAILED;
	}
	return changed ? CONFIGURED_MOUNT_HEALTH_CHANGED : CONFIGURED_MOUNT_HEALTH_READY;
}

static bool service_available_in_context(cap_id_t context, const struct registry_service_selector* selector) {
	struct registry_protocol_query query = {
		.major = selector->major,
	};
	struct registry_service_handle service = {.capability = CAP_ID_INVALID};
	struct registry_call_result result;

	(void)strlcpy(query.namespace_path, selector->namespace_path, sizeof(query.namespace_path));
	(void)strlcpy(query.protocol, selector->protocol, sizeof(query.protocol));
	result = registry_acquire_in_context(context, &query, selector->service, &service);
	if (result.status != REGISTRY_STATUS_OK) return false;
	return cap_drop(service.capability) == SYSCALL_STATUS_OK;
}

static bool service_available(const struct registry_service_selector* selector) {
	return service_available_in_context(context_get_capability(), selector);
}

static bool watch_service(cap_id_t context, cap_id_t activity, const struct registry_service_selector* selector) {
	struct registry_protocol_query query = {
		.major = selector->major,
	};
	struct registry_call_result result;
	uint64_t subscription_id;
	uint64_t counter;

	(void)strlcpy(query.namespace_path, selector->namespace_path, sizeof(query.namespace_path));
	(void)strlcpy(query.protocol, selector->protocol, sizeof(query.protocol));
	result = registry_watch_in_context(context, &query, activity, &subscription_id, &counter);
	return result.status == REGISTRY_STATUS_OK && result.transport_status == SYSCALL_STATUS_OK;
}

int supervisor_run(struct init_state* init, cap_id_t registry_process_cap) {
	struct init_configuration configuration;
	struct supervised_process processes[SUPERVISED_PROCESS_COUNT] = {
		[SUPERVISED_REGISTRY] = {.description = "registry"},
		[SUPERVISED_CONTEXT_MANAGER] = {.description = "context manager"},
		[SUPERVISED_VFS] = {.description = "VFS"},
		[SUPERVISED_BOOTFS] = {.description = "bootfs"},
		[SUPERVISED_TERMINAL] = {.description = "terminal"},
		[SUPERVISED_TTY_SESSION] = {.description = "TTY session"},
		[SUPERVISED_LOADER] = {.description = "loader"},
		[SUPERVISED_INPUT_MANAGER] = {.description = "input manager"},
		[SUPERVISED_KEYBOARD_CONTROLLER] = {.description = "keyboard controller"},
		[SUPERVISED_TEXT_INPUT] = {.description = "text input"},
		[SUPERVISED_DEVICE_MANAGER] = {.description = "device manager"},
		[SUPERVISED_IDENTITY_MANAGER] = {.description = "identity manager"},
		[SUPERVISED_SESSION_MANAGER] = {.description = "session manager"},
		[SUPERVISED_TIME] = {.description = "time"},
		[SUPERVISED_LOGIN] = {.description = "login"},
	};
	static const struct registry_service_selector vfs_selector = {
		.namespace_path = VFS_NAMESPACE,
		.protocol = VFS_PROTOCOL_NAME,
		.major = VFS_PROTOCOL_VERSION_MAJOR,
		.service = VFS_SERVICE_NAME,
	};
	static const struct registry_service_selector bootfs_selector = {
		.namespace_path = FILESYSTEM_NAMESPACE,
		.protocol = FILESYSTEM_PROTOCOL_NAME,
		.major = FILESYSTEM_PROTOCOL_VERSION_MAJOR,
		.service = BOOTFS_SERVICE_NAME,
	};
	static const struct registry_service_selector text_input_selector = {
		.namespace_path = TEXT_INPUT_NAMESPACE,
		.protocol = TEXT_INPUT_PROTOCOL_NAME,
		.major = TEXT_INPUT_PROTOCOL_VERSION_MAJOR,
		.service = TEXT_INPUT_SERVICE_NAME,
	};
	static const struct registry_service_selector tty_session_selector = {
		.namespace_path = TTY_SESSION_NAMESPACE,
		.protocol = TTY_SESSION_PROTOCOL_NAME,
		.major = TTY_SESSION_PROTOCOL_VERSION_MAJOR,
		.service = TTY_SESSION_SERVICE_NAME,
	};
	static const struct registry_service_selector loader_selector = {
		.namespace_path = PROGRAM_LOADER_NAMESPACE,
		.protocol = LOADER_PROTOCOL_NAME,
		.major = 1u,
		.service = "elf64",
	};
	static const struct registry_service_selector device_manager_selector = {
		.namespace_path = DEVICE_MANAGER_NAMESPACE,
		.protocol = DEVICE_MANAGER_PROTOCOL_NAME,
		.major = DEVICE_MANAGER_PROTOCOL_VERSION_MAJOR,
		.service = DEVICE_MANAGER_SERVICE_NAME,
	};
	const struct registry_service_selector* watched_services[] = {
		&vfs_selector,
		&tty_session_selector,
		&loader_selector,
		&device_manager_selector,
	};
	bool bootfs_mounted = false;
	bool bootfs_watch_ready = false;
	bool bootfs_at_root = true;
	bool bootfs_started = false;
	bool configuration_loaded = false;
	bool configured_mounts_ready = false;
	bool system_identities_loaded = false;
	struct configured_mount_binding configured_mounts[INIT_CONFIGURATION_MAX_MOUNTS] = {0};
	bool device_manager_started = false;
	bool driver_catalog_updated = false;
	bool terminal_started = false;
	bool terminal_ready = false;
	bool terminal_available = false;
	bool input_manager_started = false;
	bool keyboard_controller_started = false;
	bool text_input_started = false;
	bool tty_session_started = false;
	bool tty_session_ready = false;
	bool login_started = false;
	bool loader_started = false;
	bool registry_restart_pending = false;
	bool registry_watches_ready = false;
	bool vfs_ready = false;
	bool vfs_started = false;
	const char* text_input_layout_override_path;
	const char* text_input_layout = NULL;
	struct self_info self;
	channel_id_t supervisor_endpoint = CHANNEL_ID_INVALID;
	cap_id_t supervisor_activity = CAP_ID_INVALID;
	cap_id_t supervisor_control = CAP_ID_INVALID;
	cap_id_t registry_activity = CAP_ID_INVALID;
	syscall_status_t status;

	if (init == NULL || init->registry_cap == CAP_ID_INVALID || registry_process_cap == CAP_ID_INVALID) return 1;
	if (!text_input_layout_override(init, &text_input_layout_override_path)) {
		printf("init: invalid or duplicate %s boot option\n", TEXT_INPUT_LAYOUT_OPTION);
		return 1;
	}
	status = process_self_info(&self);
	if (status != SYSCALL_STATUS_OK || self.pid == PROCESS_PID_INVALID || self.self_cap == CAP_ID_INVALID) return 1;
	supervisor_pid = self.pid;
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	status = signal_create(&registry_activity);
	if (status != SYSCALL_STATUS_OK) return 1;
	status = channel_create(&supervisor_endpoint, &supervisor_activity);
	if (status == SYSCALL_STATUS_OK)
		status = cap_publish(supervisor_endpoint,
				SUPERVISOR_CONTROL_OBJECT_ID,
				supervisor_pid,
				CAP_CALL,
				CAP_ID_INVALID,
				&supervisor_control);
	if (status != SYSCALL_STATUS_OK) return 1;
	{
		struct signal_message pending;
		bool received;
		if (signal_try_wait(supervisor_activity, &pending, &received) != SYSCALL_STATUS_OK) return 1;
	}
	{
		const struct registry_monitor_argument argument = {
			.registry_activity = registry_activity,
			.control_cap = supervisor_control,
		};
		if (!spawn_worker(self.self_cap, (uintptr_t)monitor_registry, &argument, sizeof(argument))) return 1;
	}
	process_begin_launch(&processes[SUPERVISED_REGISTRY]);
	if (!process_started(&processes[SUPERVISED_REGISTRY],
				SUPERVISED_REGISTRY,
				self.self_cap,
				supervisor_control,
				registry_process_cap))
		return 1;
	for (;;) {
		if (processes[SUPERVISED_REGISTRY].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_REGISTRY]);
			bool launched = bootstrap_launch_registry(init, &process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_REGISTRY],
						SUPERVISED_REGISTRY,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			continue;
		}
		if (processes[SUPERVISED_REGISTRY].state != SUPERVISED_PROCESS_RUNNING) goto wait_for_event;
		if (registry_restart_pending) goto wait_for_event;
		if (processes[SUPERVISED_CONTEXT_MANAGER].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_CONTEXT_MANAGER]);
			bool launched = bootstrap_launch_context_manager(init, &process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_CONTEXT_MANAGER],
						SUPERVISED_CONTEXT_MANAGER,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			if (processes[SUPERVISED_CONTEXT_MANAGER].state != SUPERVISED_PROCESS_RUNNING) reset_context_manager(init);
			continue;
		}
		if (context_get_capability() == CAP_ID_INVALID) goto wait_for_event;
		if (!registry_watches_ready) {
			bool watched = true;
			for (size_t i = 0u; i < sizeof(watched_services) / sizeof(watched_services[0]); i++)
				if (!watch_service(context_get_capability(), registry_activity, watched_services[i])) watched = false;
			if (!watch_service(init->input_context_cap, registry_activity, &text_input_selector)) watched = false;
			if (!watched) {
				registry_restart_pending = true;
				(void)process_kill(processes[SUPERVISED_REGISTRY].process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
				goto wait_for_event;
			}
			registry_watches_ready = true;
			continue;
		}
		{
			bool registry_valid = false;
			if (cap_valid(init->registry_cap, &registry_valid) != SYSCALL_STATUS_OK || !registry_valid)
				goto wait_for_event;
		}
		if (!vfs_started && processes[SUPERVISED_VFS].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_VFS]);
			bool launched = bootstrap_launch_vfs(init, &process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_VFS],
						SUPERVISED_VFS,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			vfs_started = processes[SUPERVISED_VFS].state == SUPERVISED_PROCESS_RUNNING;
			if (!vfs_started && init->vfs_mount_context_cap != CAP_ID_INVALID) {
				(void)cap_drop(init->vfs_mount_context_cap);
				init->vfs_mount_context_cap = CAP_ID_INVALID;
			}
			if (!vfs_started) {
				if (init->vfs_identity_request != CAP_ID_INVALID) (void)signal_destroy(init->vfs_identity_request);
				if (init->vfs_identity_reply != CAP_ID_INVALID) (void)signal_destroy(init->vfs_identity_reply);
				init->vfs_identity_request = init->vfs_identity_reply = CAP_ID_INVALID;
				init->vfs_pid = PROCESS_PID_INVALID;
			}
			continue;
		}
		if (!vfs_ready) {
			enum vfs_readiness readiness = check_vfs_readiness(&vfs_selector);
			if (readiness == VFS_READINESS_FAILED) return 1;
			if (readiness == VFS_READINESS_READY) {
				vfs_ready = true;
				continue;
			}
		}
		if (vfs_ready && !bootfs_watch_ready) {
			const struct registry_protocol_query query = {
				.namespace_path = FILESYSTEM_NAMESPACE,
				.protocol = FILESYSTEM_PROTOCOL_NAME,
				.major = FILESYSTEM_PROTOCOL_VERSION_MAJOR,
				.minor = FILESYSTEM_PROTOCOL_VERSION_MINOR,
			};
			uint64_t id, counter;
			struct registry_call_result watch =
					registry_watch_in_context(init->vfs_mount_context_cap, &query, registry_activity, &id, &counter);
			if (watch.status != REGISTRY_STATUS_OK || watch.transport_status != SYSCALL_STATUS_OK) return 1;
			bootfs_watch_ready = true;
		}
		if (vfs_ready && !bootfs_started && processes[SUPERVISED_BOOTFS].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_BOOTFS]);
			bool launched = launch_bootfs(init, &process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_BOOTFS],
						SUPERVISED_BOOTFS,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			bootfs_started = processes[SUPERVISED_BOOTFS].state == SUPERVISED_PROCESS_RUNNING;
			continue;
		}
		if (bootfs_started && !bootfs_mounted) {
			enum bootfs_mount_readiness readiness =
					mount_bootfs(&bootfs_selector, init->vfs_mount_context_cap, bootfs_at_root);
			if (readiness == BOOTFS_MOUNT_FAILED) return 1;
			if (readiness == BOOTFS_MOUNT_READY) {
				bootfs_mounted = true;
				continue;
			}
		}
		if (bootfs_mounted && !terminal_started && processes[SUPERVISED_TERMINAL].state == SUPERVISED_PROCESS_STOPPED) {
			bool terminal_launched;
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_TERMINAL]);
			bool launched = launch_terminal(init, &terminal_launched, &process_cap);
			if (!launched) {
				if (init_terminal_cleanup(init) != SYSCALL_STATUS_OK) return 1;
				if (!process_finish_launch(&processes[SUPERVISED_TERMINAL],
							SUPERVISED_TERMINAL,
							self.self_cap,
							supervisor_control,
							false,
							process_cap))
					return 1;
				continue;
			}
			if (terminal_launched && !process_finish_launch(&processes[SUPERVISED_TERMINAL],
											 SUPERVISED_TERMINAL,
											 self.self_cap,
											 supervisor_control,
											 true,
											 process_cap))
				return 1;
			if (terminal_launched && processes[SUPERVISED_TERMINAL].state != SUPERVISED_PROCESS_RUNNING) {
				if (init_terminal_cleanup(init) != SYSCALL_STATUS_OK) return 1;
				continue;
			}
			if (!terminal_launched) processes[SUPERVISED_TERMINAL].state = SUPERVISED_PROCESS_DISABLED;
			terminal_started = true;
			terminal_ready = true;
			terminal_available = terminal_launched;
			if (terminal_launched && !use_terminal_output(init)) return 1;
			continue;
		}
		if (driver_catalog_updated && terminal_ready && !tty_session_started) {
			if (!terminal_available) {
				processes[SUPERVISED_TTY_SESSION].state = SUPERVISED_PROCESS_DISABLED;
				tty_session_started = true;
				tty_session_ready = true;
				continue;
			}
			if (processes[SUPERVISED_TTY_SESSION].state == SUPERVISED_PROCESS_STOPPED) {
				cap_id_t process_cap = CAP_ID_INVALID;
				process_begin_launch(&processes[SUPERVISED_TTY_SESSION]);
				bool launched = installed_launch_terminal_session(
						init, "tty_session.elf", "TTY session", 0u, NULL, 0u, NULL, &process_cap);
				if (!process_finish_launch(&processes[SUPERVISED_TTY_SESSION],
							SUPERVISED_TTY_SESSION,
							self.self_cap,
							supervisor_control,
							launched,
							process_cap))
					return 1;
				tty_session_started = processes[SUPERVISED_TTY_SESSION].state == SUPERVISED_PROCESS_RUNNING;
				continue;
			}
		}
		if (tty_session_started && !tty_session_ready && service_available(&tty_session_selector)) {
			if (!use_tty_output(init->terminal_pid)) return 1;
			tty_session_ready = true;
			continue;
		}
		if (terminal_ready && !configuration_loaded) {
			if (!load_system_configuration(&configuration)) return 1;
			text_input_layout = text_input_layout_override_path == NULL ? configuration.text_input_layout
			                                                            : text_input_layout_override_path;
			configuration_loaded = true;
			continue;
		}
		/* time.elf lives on the configured root, not the pre-pivot bootfs namespace. */
		if (configured_mounts_ready && (bootfs_at_root || system_identities_loaded) && loader_started &&
				processes[SUPERVISED_TIME].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_TIME]);
			bool launched = launch_time_service(init, configuration.timezone, &process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_TIME],
						SUPERVISED_TIME,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			continue;
		}
		if (configuration_loaded && !loader_started &&
				processes[SUPERVISED_LOADER].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_LOADER]);
			bool launched = bootstrap_launch(init, "loader.elf", "loader", 0u, NULL, 0u, NULL, &process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_LOADER],
						SUPERVISED_LOADER,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			loader_started = processes[SUPERVISED_LOADER].state == SUPERVISED_PROCESS_RUNNING;
			continue;
		}
		if (driver_catalog_updated && !input_manager_started &&
				processes[SUPERVISED_INPUT_MANAGER].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_INPUT_MANAGER]);
			bool launched = installed_launch_in_context(init,
					init->input_context_cap,
					"input_manager.elf",
					"input manager",
					0u,
					NULL,
					0u,
					NULL,
					&process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_INPUT_MANAGER],
						SUPERVISED_INPUT_MANAGER,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			input_manager_started = processes[SUPERVISED_INPUT_MANAGER].state == SUPERVISED_PROCESS_RUNNING;
			continue;
		}
		if (input_manager_started && !keyboard_controller_started &&
				processes[SUPERVISED_KEYBOARD_CONTROLLER].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_KEYBOARD_CONTROLLER]);
			bool launched = installed_launch_in_context(init,
					init->input_context_cap,
					"keyboard_controller.elf",
					"keyboard controller",
					0u,
					NULL,
					0u,
					NULL,
					&process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_KEYBOARD_CONTROLLER],
						SUPERVISED_KEYBOARD_CONTROLLER,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			keyboard_controller_started = processes[SUPERVISED_KEYBOARD_CONTROLLER].state == SUPERVISED_PROCESS_RUNNING;
			continue;
		}
		if (keyboard_controller_started && !text_input_started &&
				processes[SUPERVISED_TEXT_INPUT].state == SUPERVISED_PROCESS_STOPPED) {
			const char* arguments[] = {text_input_layout};
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_TEXT_INPUT]);
			bool launched = installed_launch_in_context(init,
					init->input_context_cap,
					"text_input.elf",
					"text input",
					1u,
					arguments,
					0u,
					NULL,
					&process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_TEXT_INPUT],
						SUPERVISED_TEXT_INPUT,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			text_input_started = processes[SUPERVISED_TEXT_INPUT].state == SUPERVISED_PROCESS_RUNNING;
			continue;
		}
		if (bootfs_mounted && processes[SUPERVISED_IDENTITY_MANAGER].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_IDENTITY_MANAGER]);
			bool launched = bootstrap_launch_identity_manager(init, &process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_IDENTITY_MANAGER],
						SUPERVISED_IDENTITY_MANAGER,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap))
				return 1;
			if (processes[SUPERVISED_IDENTITY_MANAGER].state != SUPERVISED_PROCESS_RUNNING)
				reset_identity_manager(init);
			continue;
		}
		if (loader_started && processes[SUPERVISED_IDENTITY_MANAGER].state == SUPERVISED_PROCESS_RUNNING &&
				!device_manager_started && processes[SUPERVISED_DEVICE_MANAGER].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			process_begin_launch(&processes[SUPERVISED_DEVICE_MANAGER]);
			enum device_manager_launch_result result = device_manager_launch(init, &process_cap);

			if (result == DEVICE_MANAGER_LAUNCH_FAILED) {
				if (!process_schedule_restart(&processes[SUPERVISED_DEVICE_MANAGER],
							SUPERVISED_DEVICE_MANAGER,
							self.self_cap,
							supervisor_control))
					return 1;
				continue;
			}
			if (result == DEVICE_MANAGER_LAUNCH_SUCCESS) {
				if (!process_finish_launch(&processes[SUPERVISED_DEVICE_MANAGER],
							SUPERVISED_DEVICE_MANAGER,
							self.self_cap,
							supervisor_control,
							true,
							process_cap))
					return 1;
				device_manager_started = processes[SUPERVISED_DEVICE_MANAGER].state == SUPERVISED_PROCESS_RUNNING;
				continue;
			}
			processes[SUPERVISED_DEVICE_MANAGER].state = SUPERVISED_PROCESS_STOPPED;
		}
		if (device_manager_started) {
			enum configured_mount_health health =
					check_configured_mounts(&configuration, configured_mounts, init->vfs_mount_context_cap);
			if (health == CONFIGURED_MOUNT_HEALTH_FAILED) return 1;
			if (health == CONFIGURED_MOUNT_HEALTH_CHANGED) {
				if (processes[SUPERVISED_SESSION_MANAGER].state == SUPERVISED_PROCESS_RUNNING) {
					if (init_session_cleanup(init) != SYSCALL_STATUS_OK ||
							process_kill(processes[SUPERVISED_SESSION_MANAGER].process_cap,
									PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED) != SYSCALL_STATUS_OK)
						return 1;
				}
				configured_mounts_ready = false;
				system_identities_loaded = false;
				driver_catalog_updated = false;
			}
		}
		if (device_manager_started && !configured_mounts_ready) {
			enum configured_mount_readiness readiness = mount_configured_filesystems(
					&configuration, configured_mounts, init->vfs_mount_context_cap, &bootfs_at_root);
			if (readiness == CONFIGURED_MOUNTS_FAILED) return 1;
			if (readiness == CONFIGURED_MOUNTS_READY) {
				configured_mounts_ready = true;
				continue;
			}
		}
		if (configured_mounts_ready && !bootfs_at_root && !system_identities_loaded &&
				processes[SUPERVISED_IDENTITY_MANAGER].state == SUPERVISED_PROCESS_RUNNING) {
			syscall_status_t reload = init_reload_system_identities(init->identity_admin_cap);
			if (reload != SYSCALL_STATUS_OK) {
				printf("init: failed to load system identities: %u\n", (unsigned)reload);
				return 1;
			}
			system_identities_loaded = true;
			continue;
		}
		if (bootfs_mounted && configured_mounts_ready && !bootfs_at_root && system_identities_loaded &&
				loader_started && device_manager_started &&
				processes[SUPERVISED_IDENTITY_MANAGER].state == SUPERVISED_PROCESS_RUNNING &&
				processes[SUPERVISED_SESSION_MANAGER].state == SUPERVISED_PROCESS_STOPPED) {
			cap_id_t process_cap = CAP_ID_INVALID;
			if (init_session_cleanup(init) != SYSCALL_STATUS_OK) return 1;
			process_begin_launch(&processes[SUPERVISED_SESSION_MANAGER]);
			bool launched = installed_launch_session_manager(init, &process_cap);
			if (!process_finish_launch(&processes[SUPERVISED_SESSION_MANAGER],
						SUPERVISED_SESSION_MANAGER,
						self.self_cap,
						supervisor_control,
						launched,
						process_cap)) {
				(void)init_session_cleanup(init);
				return 1;
			}
			if (processes[SUPERVISED_SESSION_MANAGER].state != SUPERVISED_PROCESS_RUNNING &&
					init_session_cleanup(init) != SYSCALL_STATUS_OK)
				return 1;
			continue;
		}
		if (configured_mounts_ready && (bootfs_at_root || system_identities_loaded) && !driver_catalog_updated) {
			enum driver_catalog_readiness readiness = update_driver_catalog();
			if (readiness == DRIVER_CATALOG_FAILED) return 1;
			if (readiness == DRIVER_CATALOG_READY) {
				driver_catalog_updated = true;
				continue;
			}
		}
		if (driver_catalog_updated && terminal_ready && tty_session_ready && text_input_started && !login_started) {
			if (!terminal_available) {
				processes[SUPERVISED_LOGIN].state = SUPERVISED_PROCESS_DISABLED;
				login_started = true;
				continue;
			}
			if (processes[SUPERVISED_SESSION_MANAGER].state == SUPERVISED_PROCESS_RUNNING &&
					processes[SUPERVISED_LOGIN].state == SUPERVISED_PROCESS_STOPPED &&
					service_available_in_context(init->input_context_cap, &text_input_selector) &&
					service_available(&tty_session_selector)) {
				cap_id_t process_cap = CAP_ID_INVALID;
				process_begin_launch(&processes[SUPERVISED_LOGIN]);
				bool launched = launch_login(init, &process_cap);
				if (!process_finish_launch(&processes[SUPERVISED_LOGIN],
							SUPERVISED_LOGIN,
							self.self_cap,
							supervisor_control,
							launched,
							process_cap))
					return 1;
				login_started = processes[SUPERVISED_LOGIN].state == SUPERVISED_PROCESS_RUNNING;
				continue;
			}
		}
	wait_for_event:;
		bool handled_event = false;
		for (;;) {
			struct cap_request call;
			struct supervisor_event event;
			bool received = false;

			status = channel_recv(supervisor_endpoint, &call, &event, sizeof(event), &received);
			if (status != SYSCALL_STATUS_OK) return 1;
			if (!received) break;
			handled_event = true;
			if (call.object_id != SUPERVISOR_CONTROL_OBJECT_ID || call.caller != supervisor_pid ||
					(call.rights & CAP_CALL) == 0u || call.request_size != sizeof(event)) {
				if (channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_DENIED) != SYSCALL_STATUS_OK) return 1;
				continue;
			}
			if (event.op == SUPERVISOR_EVENT_REGISTRY_CHANGE) {
				if (channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_OK) != SYSCALL_STATUS_OK) return 1;
				continue;
			}
			if (event.process >= SUPERVISED_PROCESS_COUNT) {
				if (channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT) != SYSCALL_STATUS_OK) return 1;
				continue;
			}
			struct supervised_process* process = &processes[event.process];
			if (event.generation != process->generation) {
				if (channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_OK) != SYSCALL_STATUS_OK) return 1;
				continue;
			}
			if (event.op == SUPERVISOR_EVENT_RETRY) {
				if (process->state == SUPERVISED_PROCESS_BACKOFF) process->state = SUPERVISED_PROCESS_STOPPED;
				if (channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_OK) != SYSCALL_STATUS_OK) return 1;
				continue;
			}
			if (event.op == SUPERVISOR_EVENT_WORKER_FAILED) {
				printf(INIT_ERROR_PREFIX "%s retry worker failed: %u\n",
						process->description,
						(unsigned)event.wait_status);
				(void)channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_OK);
				return 1;
			}
			if (event.op == SUPERVISOR_EVENT_MONITOR_RETRY) {
				bool success = process->state == SUPERVISED_PROCESS_RUNNING &&
				               process_spawn_monitor(process, event.process, self.self_cap, supervisor_control);
				if (channel_reply(call.call_id, NULL, 0u, success ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED) !=
						SYSCALL_STATUS_OK)
					return 1;
				if (!success) return 1;
				continue;
			}
			if (event.op != SUPERVISOR_EVENT_PROCESS_EXIT || process->state != SUPERVISED_PROCESS_RUNNING) {
				if (channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT) != SYSCALL_STATUS_OK) return 1;
				continue;
			}
			if (event.wait_status != SYSCALL_STATUS_OK) {
				printf(INIT_ERROR_PREFIX "%s monitor wait failed: %u\n",
						process->description,
						(unsigned)event.wait_status);
				if (channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_OK) != SYSCALL_STATUS_OK) return 1;
				if (!process_schedule_event(process,
							event.process,
							self.self_cap,
							supervisor_control,
							SUPERVISOR_EVENT_MONITOR_RETRY,
							SUPERVISOR_RESTART_BASE_MS))
					return 1;
				continue;
			}
			printf(INIT_ERROR_PREFIX "%s exited: wait=%u code=%llu\n",
					process->description,
					(unsigned)event.wait_status,
					(unsigned long long)event.exit_code);
			process_record_runtime(process);
			if (event.process == SUPERVISED_LOGIN && event.exit_code == PROCESS_EXIT_SUCCESS)
				process->restart.restart_count = 0u;
			process->process_cap = CAP_ID_INVALID;
			if (event.process == SUPERVISED_SESSION_MANAGER ||
					(supervisor_dependent_mask(event.process) & (1ull << SUPERVISED_SESSION_MANAGER)) != 0u) {
				if (init_session_cleanup(init) != SYSCALL_STATUS_OK) {
					(void)channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_FAILED);
					return 1;
				}
			}
			if (event.process == SUPERVISED_TERMINAL ||
					(supervisor_dependent_mask(event.process) & (1ull << SUPERVISED_TERMINAL)) != 0u) {
				(void)output_stream_set_sink(CAP_ID_INVALID, PROCESS_PID_INVALID, PROCESS_PID_INVALID);
				if (init_terminal_cleanup(init) != SYSCALL_STATUS_OK) {
					(void)channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_FAILED);
					return 1;
				}
			}
			terminate_process_dependents(processes, event.process);
			switch (event.process) {
			case SUPERVISED_REGISTRY:
				(void)output_stream_set_sink(CAP_ID_INVALID, PROCESS_PID_INVALID, PROCESS_PID_INVALID);
				system_identities_loaded = false;
				(void)registry_set_capability(CAP_ID_INVALID);
				(void)registry_set_publication_capability(CAP_ID_INVALID);
				init->registry_cap = CAP_ID_INVALID;
				registry_restart_pending = false;
				registry_watches_ready = false;
				reset_context_manager(init);
				vfs_started = false;
				vfs_ready = false;
				bootfs_started = false;
				bootfs_mounted = false;
				bootfs_watch_ready = false;
				bootfs_at_root = true;
				terminal_started = false;
				terminal_ready = false;
				terminal_available = false;
				tty_session_started = false;
				tty_session_ready = false;
				loader_started = false;
				input_manager_started = false;
				keyboard_controller_started = false;
				text_input_started = false;
				device_manager_started = false;
				login_started = false;
				configured_mounts_ready = false;
				driver_catalog_updated = false;
				memset(configured_mounts, 0, sizeof(configured_mounts));
				(void)display_set_standard_streams(CAP_ID_INVALID, init->output_stream_cap, init->output_stream_cap);
				for (enum supervised_process_id id = SUPERVISED_VFS; id < SUPERVISED_PROCESS_COUNT; id++) {
					if (processes[id].state == SUPERVISED_PROCESS_DISABLED)
						processes[id].state = SUPERVISED_PROCESS_STOPPED;
				}
				break;
			case SUPERVISED_CONTEXT_MANAGER:
				(void)output_stream_set_sink(CAP_ID_INVALID, PROCESS_PID_INVALID, PROCESS_PID_INVALID);
				reset_context_manager(init);
				registry_watches_ready = false;
				break;
			case SUPERVISED_VFS:
				system_identities_loaded = false;
				bootfs_watch_ready = false;
				if (init->vfs_identity_request != CAP_ID_INVALID) (void)signal_destroy(init->vfs_identity_request);
				if (init->vfs_identity_reply != CAP_ID_INVALID) (void)signal_destroy(init->vfs_identity_reply);
				init->vfs_identity_request = init->vfs_identity_reply = CAP_ID_INVALID;
				init->vfs_pid = PROCESS_PID_INVALID;
				if (init->vfs_mount_context_cap != CAP_ID_INVALID) (void)cap_drop(init->vfs_mount_context_cap);
				init->vfs_mount_context_cap = CAP_ID_INVALID;
				vfs_started = false;
				vfs_ready = false;
				bootfs_mounted = false;
				bootfs_at_root = true;
				configured_mounts_ready = false;
				driver_catalog_updated = false;
				memset(configured_mounts, 0, sizeof(configured_mounts));
				break;
			case SUPERVISED_BOOTFS:
				bootfs_started = false;
				bootfs_mounted = false;
				break;
			case SUPERVISED_TERMINAL:
				(void)output_stream_set_sink(CAP_ID_INVALID, PROCESS_PID_INVALID, PROCESS_PID_INVALID);
				terminal_started = false;
				terminal_ready = false;
				terminal_available = false;
				(void)display_set_standard_streams(CAP_ID_INVALID, init->output_stream_cap, init->output_stream_cap);
				break;
			case SUPERVISED_TTY_SESSION:
				tty_session_started = false;
				tty_session_ready = false;
				if (!terminal_ready || !terminal_available || !use_terminal_output(init))
					(void)output_stream_set_sink(CAP_ID_INVALID, PROCESS_PID_INVALID, PROCESS_PID_INVALID);
				(void)display_set_standard_streams(CAP_ID_INVALID, init->output_stream_cap, init->output_stream_cap);
				break;
			case SUPERVISED_LOADER:
				loader_started = false;
				break;
			case SUPERVISED_INPUT_MANAGER:
				input_manager_started = false;
				break;
			case SUPERVISED_KEYBOARD_CONTROLLER:
				keyboard_controller_started = false;
				break;
			case SUPERVISED_TEXT_INPUT:
				text_input_started = false;
				break;
			case SUPERVISED_DEVICE_MANAGER:
				device_manager_started = false;
				driver_catalog_updated = false;
				break;
			case SUPERVISED_IDENTITY_MANAGER:
				system_identities_loaded = false;
				reset_identity_manager(init);
				break;
			case SUPERVISED_SESSION_MANAGER:
				break;
			case SUPERVISED_LOGIN:
				login_started = false;
				break;
			case SUPERVISED_TIME:
				break;
			case SUPERVISED_PROCESS_COUNT:
				return 1;
			}
			if (channel_reply(call.call_id, NULL, 0u, SYSCALL_STATUS_OK) != SYSCALL_STATUS_OK) return 1;
			if (!process_schedule_restart(process, event.process, self.self_cap, supervisor_control)) return 1;
		}
		for (;;) {
			struct channel_event event;
			bool received = false;
			status = channel_event_recv(supervisor_endpoint, &event, &received);
			if (status != SYSCALL_STATUS_OK) return 1;
			if (!received) break;
		}
		if (handled_event) continue;
		struct signal_message activity;
		if (signal_wait(supervisor_activity, &activity) != SYSCALL_STATUS_OK) return 1;
	}
}
