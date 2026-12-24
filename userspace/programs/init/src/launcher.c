#include "launcher.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <base/loader.h>
#include <base/math.h>
#include <base/module.h>
#include <base/startup.h>
#include <base/thread.h>

#include <protocol/context_manager.h>
#include <protocol/filesystem.h>
#include <protocol/identity_manager.h>
#include <protocol/session_manager.h>
#include <protocol/tty_session.h>
#include <protocol/vfs.h>
#include <system/capability.h>
#include <system/kernel_resource.h>
#include <system/loader.h>
#include <system/module.h>
#include <system/process.h>
#include <system/signal.h>
#include <system/time.h>
#include <runtime/context.h>
#include <runtime/context_manager.h>
#include <runtime/program.h>
#include <runtime/registry.h>
#include <runtime/vfs.h>

#include <terminal/startup.h>

#include "identity.h"
#include "session.h"
#include "terminal.h"

#define TTY_SESSION_PROTOCOL_VERSION_MAJOR 1u
#define TTY_SESSION_PROTOCOL_VERSION_MINOR 0u
#define VFS_PROTOCOL_VERSION_MAJOR 1u
#define VFS_PROTOCOL_VERSION_MINOR 0u
#define INSTALLED_PROGRAM_DIRECTORY "/bin/"
#define INSTALLED_PROGRAM_LOADER "elf64"

enum bootstrap_input_source {
	BOOTSTRAP_INPUT_NONE,
	BOOTSTRAP_INPUT_TERMINAL,
	BOOTSTRAP_INPUT_TTY_SESSION,
};

static bool drop_owned_capability(cap_id_t* capability, const char* description) {
	syscall_status_t status;

	if (capability == NULL || *capability == CAP_ID_INVALID) return true;
	status = cap_drop(*capability);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: %s capability drop failed: %u\n", description, (unsigned)status);
		return false;
	}
	*capability = CAP_ID_INVALID;
	return true;
}

static void rollback_bootstrap_process(
		struct loader_load_response* loaded, cap_id_t* thread_cap, const char* description) {
	syscall_status_t status;

	if (loaded == NULL || loaded->process_cap == CAP_ID_INVALID) return;
	(void)drop_owned_capability(thread_cap, "bootstrap thread");
	(void)drop_owned_capability(&loaded->address_space_cap, "bootstrap address-space");

	status = process_kill(loaded->process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: %s process kill during rollback failed: %u\n", description, (unsigned)status);
	}
	status = process_wait(loaded->process_cap, NULL);
	if (status == SYSCALL_STATUS_OK) {
		loaded->process_cap = CAP_ID_INVALID;
		loaded->address_space_cap = CAP_ID_INVALID;
		if (thread_cap != NULL) *thread_cap = CAP_ID_INVALID;
		return;
	}
	printf("init: %s process wait during rollback failed: %u\n", description, (unsigned)status);
	(void)drop_owned_capability(&loaded->process_cap, description);
}

static syscall_status_t delegate_output_stream(
		const struct init_state* init, process_id_t target, bool delegatable, cap_id_t* out_capability) {
	const struct registry_protocol_query query = {
		.namespace_path = TTY_SESSION_NAMESPACE,
		.protocol = TTY_SESSION_PROTOCOL_NAME,
		.major = TTY_SESSION_PROTOCOL_VERSION_MAJOR,
		.minor = TTY_SESSION_PROTOCOL_VERSION_MINOR,
	};
	cap_rights_t rights = CAP_CALL | CAP_WRITE | (delegatable ? CAP_DELEGATE : 0u);

	if (init == NULL || target == PROCESS_PID_INVALID || out_capability == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_capability = CAP_ID_INVALID;

	if (delegatable && registry_get_capability() != CAP_ID_INVALID && context_get_capability() != CAP_ID_INVALID) {
		struct registry_call_result result =
				registry_grant(target, &query, TTY_SESSION_SERVICE_NAME, rights, out_capability);
		if (result.transport_status != SYSCALL_STATUS_OK) return result.transport_status;
		if (result.status == REGISTRY_STATUS_OK) return SYSCALL_STATUS_OK;
		if (result.status != REGISTRY_STATUS_NOT_FOUND) return SYSCALL_STATUS_FAILED;
	}

	return cap_delegate(init->output_stream_cap, target, rights, out_capability);
}

static syscall_status_t install_input_stream(const struct init_state* init, process_id_t target,
		enum bootstrap_input_source source, bool delegatable, cap_id_t* out_capability) {
	struct registry_protocol_query query = {0};
	const char* service;
	cap_rights_t rights;

	if (target == PROCESS_PID_INVALID || source == BOOTSTRAP_INPUT_NONE || out_capability == NULL)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	if (source == BOOTSTRAP_INPUT_TERMINAL) {
		if (init == NULL || init->terminal_cap == CAP_ID_INVALID) return SYSCALL_STATUS_UNAVAILABLE;
		rights = TERMINAL_TTY_RIGHTS | (delegatable ? CAP_DELEGATE : 0u);
		return cap_delegate(init->terminal_cap, target, rights, out_capability);
	}
	if (source != BOOTSTRAP_INPUT_TTY_SESSION) return SYSCALL_STATUS_BAD_ARGUMENT;
	(void)strlcpy(query.namespace_path, TTY_SESSION_NAMESPACE, sizeof(query.namespace_path));
	(void)strlcpy(query.protocol, TTY_SESSION_PROTOCOL_NAME, sizeof(query.protocol));
	query.major = TTY_SESSION_PROTOCOL_VERSION_MAJOR;
	query.minor = TTY_SESSION_PROTOCOL_VERSION_MINOR;
	service = TTY_SESSION_SERVICE_NAME;
	rights = TTY_SESSION_CONTROL_RIGHTS;
	if (delegatable) rights |= CAP_DELEGATE;
	*out_capability = CAP_ID_INVALID;
	struct registry_call_result result = registry_grant(target, &query, service, rights, out_capability);
	if (result.status == REGISTRY_STATUS_OK) return SYSCALL_STATUS_OK;
	return result.status == REGISTRY_STATUS_NOT_FOUND ? SYSCALL_STATUS_UNAVAILABLE : SYSCALL_STATUS_FAILED;
}

static bool bootstrap_launch_internal(const struct init_state* init, const char* module_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t startup_context,
		enum bootstrap_input_source input_source, bool delegatable_output, bool global_publication,
		process_id_t* out_pid, cap_id_t* out_process_cap) {
	struct module_provider_resolve_response module = {.cap = CAP_ID_INVALID};
	struct loader_load_response loaded;
	struct process_info_response process_info;
	struct process_startup_info* startup = NULL;
	cap_id_t* startup_capabilities;
	size_t startup_capability_count;
	size_t startup_capability_size;
	size_t startup_argv_size = 0u;
	size_t executable_size;
	size_t startup_size;
	cap_id_t registry_cap = CAP_ID_INVALID;
	cap_id_t loader_cap = CAP_ID_INVALID;
	cap_id_t modules_cap = CAP_ID_INVALID;
	cap_id_t allocator_cap = CAP_ID_INVALID;
	cap_id_t input_stream_cap = CAP_ID_INVALID;
	cap_id_t output_stream_cap = CAP_ID_INVALID;
	cap_id_t context_cap = CAP_ID_INVALID;
	cap_id_t thread_cap = CAP_ID_INVALID;
	syscall_status_t status;
	bool temporary_caps_released;

	if (init == NULL || module_name == NULL || module_name[0] == '\0' || description == NULL ||
			(argc != 0u && argv == NULL) || argc >= UINT32_MAX || (capability_count != 0u && capabilities == NULL) ||
			capability_count > UINT32_MAX - PROCESS_STARTUP_CAP_COUNT ||
			(out_process_cap != NULL && *out_process_cap != CAP_ID_INVALID))
		return false;
	executable_size = strlen(module_name) + 1u;
	startup_argv_size = executable_size;
	for (size_t i = 0u; i < argc; i++) {
		if (argv[i] == NULL) return false;
		size_t length = strlen(argv[i]);
		if (length == SIZE_MAX || add_overflow_size(startup_argv_size, length + 1u, &startup_argv_size)) return false;
	}
	startup_capability_count = PROCESS_STARTUP_CAP_COUNT + capability_count;
	if (mul_overflow_size(startup_capability_count, sizeof(*startup_capabilities), &startup_capability_size) ||
			add_overflow_size(sizeof(*startup), startup_capability_size, &startup_size) ||
			add_overflow_size(startup_size, startup_argv_size, &startup_size) ||
			startup_size > THREAD_START_ARG_MAX_SIZE)
		return false;
	for (size_t i = 0u; i < capability_count; i++) {
		if (capabilities[i].capability != CAP_ID_INVALID && capabilities[i].rights == 0u) return false;
	}
	loaded.process_cap = CAP_ID_INVALID;
	loaded.address_space_cap = CAP_ID_INVALID;
	status = kernel_resource_acquire(init->kernel_resources_cap, KERNEL_RESOURCE_TYPE_LOADER, &loader_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: kernel loader acquisition failed: %u\n", (unsigned)status);
		return false;
	}
	status = kernel_resource_acquire(init->kernel_resources_cap, KERNEL_RESOURCE_TYPE_MODULES, &modules_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: modules provider acquisition failed: %u\n", (unsigned)status);
		(void)drop_owned_capability(&loader_cap, "kernel loader");
		return false;
	}
	status = module_resolve(modules_cap, module_name, strlen(module_name) + 1u, &module);
	if (!drop_owned_capability(&modules_cap, "modules provider")) {
		(void)drop_owned_capability(&module.cap, "bootstrap module");
		(void)drop_owned_capability(&loader_cap, "kernel loader");
		return false;
	}
	if (status != SYSCALL_STATUS_OK) {
		printf("init: %s module resolution failed: %u\n", module_name, (unsigned)status);
		(void)drop_owned_capability(&loader_cap, "kernel loader");
		return false;
	}
	cap_id_t domain_cap = CAP_ID_INVALID;
	status = kernel_resource_acquire(init->kernel_resources_cap, KERNEL_RESOURCE_TYPE_PROCESS_DOMAIN, &domain_cap);
	if (status == SYSCALL_STATUS_OK) status = loader_load(loader_cap, module.cap, domain_cap, &loaded);
	if (domain_cap != CAP_ID_INVALID) (void)cap_drop(domain_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: %s load failed: %u\n", module_name, (unsigned)status);
	}
	temporary_caps_released = drop_owned_capability(&module.cap, "bootstrap module");
	if (!drop_owned_capability(&loader_cap, "kernel loader")) temporary_caps_released = false;
	if (status != SYSCALL_STATUS_OK) {
		rollback_bootstrap_process(&loaded, &thread_cap, description);
		return false;
	}
	if (!temporary_caps_released) goto fail;
	if (!drop_owned_capability(&loaded.address_space_cap, "bootstrap address-space")) goto fail;
	status = process_get_info(loaded.process_cap, &process_info);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: %s process query failed: %u\n", description, (unsigned)status);
		goto fail;
	}
	status = cap_delegate(init->memory_allocator_cap,
			process_info.pid,
			CAP_CALL | CAP_READ | CAP_ALLOCATE | CAP_DELEGATE,
			&allocator_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: MemoryAllocator delegation failed: %u\n", (unsigned)status);
		goto fail;
	}
	if (init->registry_cap != CAP_ID_INVALID) {
		status = cap_delegate_peer(
				init->registry_cap, process_info.pid, CAP_CALL | CAP_DELEGATE | CAP_DELEGATE_PEER, &registry_cap);
		if (status != SYSCALL_STATUS_OK) {
			printf("init: registry capability delegation failed: %u\n", (unsigned)status);
			goto fail;
		}
	}
	cap_id_t current_context = startup_context == CAP_ID_INVALID ? context_get_capability() : startup_context;
	if (current_context != CAP_ID_INVALID) {
		status = cap_delegate(current_context, process_info.pid, CONTEXT_DEFAULT_RIGHTS, &context_cap);
		if (status != SYSCALL_STATUS_OK) {
			printf("init: context capability delegation failed: %u\n", (unsigned)status);
			goto fail;
		}
	}
	status = delegate_output_stream(init, process_info.pid, delegatable_output, &output_stream_cap);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: output stream delegation failed: %u\n", (unsigned)status);
		goto fail;
	}
	if (input_source != BOOTSTRAP_INPUT_NONE) {
		status = install_input_stream(init, process_info.pid, input_source, false, &input_stream_cap);
		if (status != SYSCALL_STATUS_OK) {
			printf("init: input stream installation failed: %u\n", (unsigned)status);
			goto fail;
		}
	}
	startup = calloc(1u, startup_size);
	if (startup == NULL) goto fail;
	*startup = (struct process_startup_info){
		.size = (uint32_t)startup_size,
		.heap_base = loaded.heap_base,
		.heap_size = loaded.heap_size,
		.memory_allocator_cap = allocator_cap,
		.registry_cap = registry_cap,
		.context_cap = context_cap,
		.capc = (uint32_t)startup_capability_count,
		.capv_offset = sizeof(*startup),
		.argc = (uint32_t)argc + 1u,
		.argv_offset = (uint32_t)(sizeof(*startup) + startup_capability_size),
		.argv_size = (uint32_t)startup_argv_size,
	};
	startup_capabilities = (cap_id_t*)((uint8_t*)startup + startup->capv_offset);
	startup_capabilities[PROCESS_STARTUP_CAP_STDIN] = input_stream_cap;
	startup_capabilities[PROCESS_STARTUP_CAP_STDOUT] = output_stream_cap;
	startup_capabilities[PROCESS_STARTUP_CAP_STDERR] = output_stream_cap;
	if (global_publication) {
		status = cap_delegate(registry_get_publication_capability(),
				process_info.pid,
				REGISTRY_PUBLICATION_RIGHTS,
				&startup_capabilities[PROCESS_STARTUP_CAP_REGISTRY_PUBLICATION]);
		if (status != SYSCALL_STATUS_OK) {
			printf("init: %s publication authority delegation failed: %u\n", description, (unsigned)status);
			goto fail;
		}
	}
	for (size_t i = 0u; i < capability_count; i++) {
		if (capabilities[i].capability == CAP_ID_INVALID) continue;
		status = cap_delegate(capabilities[i].capability,
				process_info.pid,
				capabilities[i].rights,
				&startup_capabilities[PROCESS_STARTUP_CAP_COUNT + i]);
		if (status != SYSCALL_STATUS_OK) {
			printf("init: %s capability delegation failed: %u\n", description, (unsigned)status);
			goto fail;
		}
	}
	char* argument_cursor = (char*)startup + startup->argv_offset;
	memcpy(argument_cursor, module_name, executable_size);
	argument_cursor += executable_size;
	for (size_t i = 0u; i < argc; i++) {
		size_t length = strlen(argv[i]) + 1u;
		memcpy(argument_cursor, argv[i], length);
		argument_cursor += length;
	}
	status = process_run(loaded.process_cap, loaded.entry, startup, startup_size, &thread_cap);
	free(startup);
	startup = NULL;
	if (status != SYSCALL_STATUS_OK) {
		printf("init: %s process start failed: %u\n", description, (unsigned)status);
		goto fail;
	}
	if (!drop_owned_capability(&thread_cap, "bootstrap thread")) goto fail;
	if (out_pid != NULL) *out_pid = process_info.pid;
	if (out_process_cap != NULL) {
		*out_process_cap = loaded.process_cap;
		loaded.process_cap = CAP_ID_INVALID;
	}
	else {
		status = process_detach(loaded.process_cap);
		if (status != SYSCALL_STATUS_OK) {
			printf("init: %s process detach failed: %u\n", description, (unsigned)status);
			goto fail;
		}
		(void)drop_owned_capability(&loaded.process_cap, "bootstrap process");
	}
	return true;

fail:
	free(startup);
	rollback_bootstrap_process(&loaded, &thread_cap, description);
	return false;
}

bool bootstrap_launch_registry(struct init_state* init, cap_id_t* out_process_cap) {
	char init_pid_argument[32];
	const char* arguments[] = {init_pid_argument};
	struct program_capability_argument capability;
	struct signal_message message;
	struct self_info self;
	process_id_t registry_pid = PROCESS_PID_INVALID;
	cap_id_t ready_cap = CAP_ID_INVALID;
	syscall_status_t status;
	bool launched;

	if (init == NULL || out_process_cap == NULL || *out_process_cap != CAP_ID_INVALID) return false;
	status = process_self_info(&self);
	if (status != SYSCALL_STATUS_OK || self.pid == PROCESS_PID_INVALID) return false;
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (snprintf(init_pid_argument, sizeof(init_pid_argument), "%llu", (unsigned long long)self.pid) <= 0) return false;
	status = signal_create(&ready_cap);
	if (status != SYSCALL_STATUS_OK) return false;
	capability = (struct program_capability_argument){.capability = ready_cap, .rights = CAP_SIGNAL};
	launched = bootstrap_launch_internal(init,
			"registry.elf",
			"registry",
			1u,
			arguments,
			1u,
			&capability,
			CAP_ID_INVALID,
			BOOTSTRAP_INPUT_NONE,
			false,
			false,
			&registry_pid,
			out_process_cap);
	if (!launched) {
		(void)signal_destroy(ready_cap);
		return false;
	}
	status = signal_wait(ready_cap, &message);
	(void)signal_destroy(ready_cap);
	if (status != SYSCALL_STATUS_OK || message.sender != registry_pid || message.payload.args[0] == CAP_ID_INVALID ||
			message.payload.args[1] == CAP_ID_INVALID) {
		(void)process_kill(*out_process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		(void)process_wait(*out_process_cap, NULL);
		*out_process_cap = CAP_ID_INVALID;
		return false;
	}
	if (registry_set_capability(message.payload.args[0]) != SYSCALL_STATUS_OK ||
			registry_set_publication_capability(message.payload.args[1]) != SYSCALL_STATUS_OK) {
		(void)registry_set_capability(CAP_ID_INVALID);
		(void)registry_set_publication_capability(CAP_ID_INVALID);
		(void)process_kill(*out_process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		(void)process_wait(*out_process_cap, NULL);
		*out_process_cap = CAP_ID_INVALID;
		return false;
	}
	init->registry_cap = message.payload.args[0];
	return true;
}

static syscall_status_t create_service_context(cap_id_t environment, const char* name, cap_id_t* context) {
	cap_id_t shadow = CAP_ID_INVALID;
	syscall_status_t status = environment_create_context(environment, name, CONTEXT_DEFAULT_RIGHTS, context, &shadow);
	if (status == SYSCALL_STATUS_OK) status = cap_drop(shadow);
	if (status != SYSCALL_STATUS_OK && *context != CAP_ID_INVALID) {
		(void)cap_drop(*context);
		*context = CAP_ID_INVALID;
	}
	return status;
}

bool bootstrap_launch_context_manager(struct init_state* init, cap_id_t* out_process_cap) {
	char init_pid_argument[32];
	const char* arguments[] = {init_pid_argument};
	struct program_capability_argument capabilities[CONTEXT_MANAGER_STARTUP_CAPABILITY_COUNT];
	struct signal_message message;
	struct self_info self;
	process_id_t manager_pid = PROCESS_PID_INVALID;
	cap_id_t root_domain = CAP_ID_INVALID;
	cap_id_t ready_cap = CAP_ID_INVALID;
	cap_id_t context_cap = CAP_ID_INVALID;
	cap_id_t context_shadow = CAP_ID_INVALID;
	cap_id_t input_context = CAP_ID_INVALID;
	syscall_status_t status;
	bool launched;

	if (init == NULL || out_process_cap == NULL || *out_process_cap != CAP_ID_INVALID ||
			init->context_manager_cap != CAP_ID_INVALID || init->host_environment_cap != CAP_ID_INVALID ||
			context_get_capability() != CAP_ID_INVALID)
		return false;
	status = process_self_info(&self);
	if (status != SYSCALL_STATUS_OK || self.pid == PROCESS_PID_INVALID) return false;
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (snprintf(init_pid_argument, sizeof(init_pid_argument), "%llu", (unsigned long long)self.pid) <= 0) return false;
	status = kernel_resource_acquire(init->kernel_resources_cap, KERNEL_RESOURCE_TYPE_PROCESS_DOMAIN, &root_domain);
	if (status != SYSCALL_STATUS_OK) return false;
	status = signal_create(&ready_cap);
	if (status != SYSCALL_STATUS_OK) {
		(void)cap_drop(root_domain);
		return false;
	}
	capabilities[CONTEXT_MANAGER_STARTUP_ROOT_DOMAIN] =
			(struct program_capability_argument){.capability = root_domain, .rights = PROCESS_DOMAIN_FULL_RIGHTS};
	capabilities[CONTEXT_MANAGER_STARTUP_READY] =
			(struct program_capability_argument){.capability = ready_cap, .rights = CAP_SIGNAL};
	capabilities[CONTEXT_MANAGER_STARTUP_SHADOW_ALLOCATOR] = (struct program_capability_argument){
		.capability = registry_get_publication_capability(),
		.rights = CAP_CALL | CAP_ALLOCATE,
	};
	launched = bootstrap_launch_internal(init,
			"context_manager.elf",
			"context manager",
			1u,
			arguments,
			CONTEXT_MANAGER_STARTUP_CAPABILITY_COUNT,
			capabilities,
			CAP_ID_INVALID,
			BOOTSTRAP_INPUT_NONE,
			false,
			true,
			&manager_pid,
			out_process_cap);
	(void)cap_drop(root_domain);
	if (!launched) {
		(void)signal_destroy(ready_cap);
		return false;
	}
	status = signal_wait(ready_cap, &message);
	(void)signal_destroy(ready_cap);
	if (status != SYSCALL_STATUS_OK || message.sender != manager_pid || message.payload.args[0] == CAP_ID_INVALID ||
			message.payload.args[1] == CAP_ID_INVALID || message.payload.args[2] == CAP_ID_INVALID)
		goto failed;
	struct registry_call_result provider = registry_set_context_provider(message.payload.args[0]);
	if (provider.status != REGISTRY_STATUS_OK || provider.transport_status != SYSCALL_STATUS_OK) goto failed;
	status = environment_create_context(
			message.payload.args[1], "initial", CONTEXT_DEFAULT_RIGHTS, &context_cap, &context_shadow);
	if (status != SYSCALL_STATUS_OK) goto failed;
	status = create_service_context(message.payload.args[1], "input", &input_context);
	if (status != SYSCALL_STATUS_OK) goto failed;
	if (context_set_capability(context_cap) != SYSCALL_STATUS_OK) {
		(void)context_set_capability(CAP_ID_INVALID);
		goto failed;
	}
	init->context_manager_cap = message.payload.args[0];
	init->context_manager_pid = manager_pid;
	init->host_environment_cap = message.payload.args[1];
	init->host_shadow_cap = message.payload.args[2];
	init->initial_shadow_cap = context_shadow;
	init->input_context_cap = input_context;
	return true;
failed:
	if (input_context != CAP_ID_INVALID) (void)cap_drop(input_context);
	if (context_cap != CAP_ID_INVALID) (void)cap_drop(context_cap);
	if (context_shadow != CAP_ID_INVALID) (void)cap_drop(context_shadow);
	(void)process_kill(*out_process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	(void)process_wait(*out_process_cap, NULL);
	*out_process_cap = CAP_ID_INVALID;
	return false;
}

bool bootstrap_launch(const struct init_state* init, const char* module_name, const char* description, size_t argc,
		const char* const argv[], size_t capability_count, const struct program_capability_argument capabilities[],
		cap_id_t* out_process_cap) {
	return bootstrap_launch_internal(init,
			module_name,
			description,
			argc,
			argv,
			capability_count,
			capabilities,
			CAP_ID_INVALID,
			BOOTSTRAP_INPUT_NONE,
			false,
			true,
			NULL,
			out_process_cap);
}

bool bootstrap_launch_terminal_session(const struct init_state* init, const char* module_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap) {
	return bootstrap_launch_internal(init,
			module_name,
			description,
			argc,
			argv,
			capability_count,
			capabilities,
			CAP_ID_INVALID,
			BOOTSTRAP_INPUT_TERMINAL,
			false,
			true,
			NULL,
			out_process_cap);
}

bool bootstrap_launch_interactive(const struct init_state* init, const char* module_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap) {
	return bootstrap_launch_internal(init,
			module_name,
			description,
			argc,
			argv,
			capability_count,
			capabilities,
			CAP_ID_INVALID,
			BOOTSTRAP_INPUT_TTY_SESSION,
			true,
			false,
			NULL,
			out_process_cap);
}

bool bootstrap_launch_in_context(const struct init_state* init, cap_id_t context, const char* module_name,
		const char* description, size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap) {
	if (context == CAP_ID_INVALID) return false;
	return bootstrap_launch_internal(init,
			module_name,
			description,
			argc,
			argv,
			capability_count,
			capabilities,
			context,
			BOOTSTRAP_INPUT_NONE,
			false,
			true,
			NULL,
			out_process_cap);
}

static syscall_status_t acquire_output_stream(
		const struct init_state* init, bool interactive, cap_id_t* out_capability, bool* out_owned) {
	const struct registry_protocol_query query = {
		.namespace_path = TTY_SESSION_NAMESPACE,
		.protocol = TTY_SESSION_PROTOCOL_NAME,
		.major = TTY_SESSION_PROTOCOL_VERSION_MAJOR,
		.minor = TTY_SESSION_PROTOCOL_VERSION_MINOR,
	};
	struct self_info self = {0};

	if (init == NULL || out_capability == NULL || out_owned == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_capability = CAP_ID_INVALID;
	*out_owned = false;

	if (!interactive) {
		*out_capability = init->output_stream_cap;
		return SYSCALL_STATUS_OK;
	}

	syscall_status_t status = process_self_info(&self);
	if (status != SYSCALL_STATUS_OK) return status;
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);

	struct registry_call_result result = registry_grant(
			self.pid, &query, TTY_SESSION_SERVICE_NAME, CAP_CALL | CAP_WRITE | CAP_DELEGATE, out_capability);
	if (result.status == REGISTRY_STATUS_OK && result.transport_status == SYSCALL_STATUS_OK) {
		*out_owned = true;
		return SYSCALL_STATUS_OK;
	}
	if (result.transport_status != SYSCALL_STATUS_OK) return result.transport_status;
	if (result.status != REGISTRY_STATUS_NOT_FOUND) return SYSCALL_STATUS_FAILED;

	*out_capability = init->output_stream_cap;
	return SYSCALL_STATUS_OK;
}

static bool installed_launch_internal(const struct init_state* init, const char* file_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t startup_context,
		enum bootstrap_input_source input_source, bool delegatable_output, bool global_publication,
		cap_id_t* out_process_cap) {
	const struct registry_protocol_query vfs_query = {
		.namespace_path = VFS_NAMESPACE,
		.protocol = VFS_PROTOCOL_NAME,
		.major = VFS_PROTOCOL_VERSION_MAJOR,
		.minor = VFS_PROTOCOL_VERSION_MINOR,
	};
	struct registry_service_handle vfs = {.capability = CAP_ID_INVALID};
	struct filesystem_node_handle executable = {.capability = CAP_ID_INVALID};
	struct program_load_result loaded = {.load_cap = CAP_ID_INVALID, .process_id = PROCESS_PID_INVALID};
	struct program_run_result running = {.process_cap = CAP_ID_INVALID, .thread_cap = CAP_ID_INVALID};
	struct program_capability_argument* capv = NULL;
	cap_id_t input_cap = CAP_ID_INVALID;
	cap_id_t output_cap = CAP_ID_INVALID;
	char* path = NULL;
	size_t file_name_size;
	size_t path_size;
	syscall_status_t status;
	bool output_owned = false;
	bool success = false;
	process_id_t init_pid = PROCESS_PID_INVALID;

	if (init == NULL || file_name == NULL || file_name[0] == '\0' || strchr(file_name, '/') != NULL ||
			description == NULL || (argc != 0u && argv == NULL) || (capability_count != 0u && capabilities == NULL) ||
			capability_count > SIZE_MAX - PROCESS_STARTUP_CAP_COUNT || out_process_cap == NULL ||
			*out_process_cap != CAP_ID_INVALID)
		return false;
	file_name_size = strlen(file_name);
	if (file_name_size > SIZE_MAX - sizeof(INSTALLED_PROGRAM_DIRECTORY)) return false;
	path_size = sizeof(INSTALLED_PROGRAM_DIRECTORY) - 1u + file_name_size;
	path = malloc(path_size + 1u);
	if (path == NULL) goto cleanup;
	memcpy(path, INSTALLED_PROGRAM_DIRECTORY, sizeof(INSTALLED_PROGRAM_DIRECTORY) - 1u);
	memcpy(path + sizeof(INSTALLED_PROGRAM_DIRECTORY) - 1u, file_name, file_name_size + 1u);
	struct registry_call_result registry_result = registry_acquire(&vfs_query, VFS_SERVICE_NAME, &vfs);
	if (registry_result.status != REGISTRY_STATUS_OK || registry_result.transport_status != SYSCALL_STATUS_OK) {
		printf("init: VFS acquisition for %s failed: %u\n", description, (unsigned)registry_result.status);
		goto cleanup;
	}
	struct filesystem_call_result open_result =
			vfs_open(vfs.capability, path, path_size, CAP_READ | CAP_DELEGATE, &executable);
	if (open_result.transport_status != SYSCALL_STATUS_OK || open_result.status != FILESYSTEM_STATUS_OK ||
			executable.info.type != FILESYSTEM_NODE_FILE) {
		printf("init: opening %s failed: transport=%u status=%u\n",
				path,
				(unsigned)open_result.transport_status,
				(unsigned)open_result.status);
		goto cleanup;
	}
	cap_id_t selected_context = startup_context == CAP_ID_INVALID ? context_get_capability() : startup_context;
	status = program_load_with_context(
			INSTALLED_PROGRAM_LOADER, selected_context, executable.capability, file_name, file_name_size, &loaded);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: loading %s failed: %u\n", path, (unsigned)status);
		goto cleanup;
	}
	if (input_source != BOOTSTRAP_INPUT_NONE) {
		struct self_info self = {
			.self_cap = CAP_ID_INVALID, .address_space_cap = CAP_ID_INVALID, .main_thread_cap = CAP_ID_INVALID
		};
		status = process_self_info(&self);
		if (status == SYSCALL_STATUS_OK) init_pid = self.pid;
		if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
		if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
		if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
		if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
		if (status != SYSCALL_STATUS_OK || init_pid == PROCESS_PID_INVALID) goto cleanup;
		status = install_input_stream(init, init_pid, input_source, true, &input_cap);
		if (status != SYSCALL_STATUS_OK) {
			printf("init: input stream acquisition for %s failed: %u\n", description, (unsigned)status);
			goto cleanup;
		}
	}
	status = acquire_output_stream(init, delegatable_output, &output_cap, &output_owned);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: output stream acquisition for %s failed: %u\n", description, (unsigned)status);
		goto cleanup;
	}
	capv = calloc(PROCESS_STARTUP_CAP_COUNT + capability_count, sizeof(*capv));
	if (capv == NULL) goto cleanup;
	capv[PROCESS_STARTUP_CAP_STDIN] = (struct program_capability_argument){
		.capability = input_cap,
		.rights = input_cap == CAP_ID_INVALID ? 0u
		                                      : (input_source == BOOTSTRAP_INPUT_TERMINAL ? TERMINAL_TTY_RIGHTS
		                                                                                  : TTY_SESSION_CONTROL_RIGHTS),
	};
	capv[PROCESS_STARTUP_CAP_STDOUT] = (struct program_capability_argument){
		.capability = output_cap,
		.rights = CAP_CALL | CAP_WRITE | (delegatable_output ? CAP_DELEGATE : 0u),
	};
	capv[PROCESS_STARTUP_CAP_STDERR] = capv[PROCESS_STARTUP_CAP_STDOUT];
	if (global_publication) {
		cap_id_t publication = registry_get_publication_capability();
		if (publication == CAP_ID_INVALID) goto cleanup;
		capv[PROCESS_STARTUP_CAP_REGISTRY_PUBLICATION] = (struct program_capability_argument){
			.capability = publication,
			.rights = REGISTRY_PUBLICATION_RIGHTS,
		};
	}
	for (size_t index = 0u; index < capability_count; index++)
		capv[PROCESS_STARTUP_CAP_COUNT + index] = capabilities[index];
	status = program_run(&loaded, argc, argv, PROCESS_STARTUP_CAP_COUNT + capability_count, capv, &running);
	if (status != SYSCALL_STATUS_OK) {
		printf("init: starting %s failed: %u\n", path, (unsigned)status);
		goto cleanup;
	}
	loaded.load_cap = CAP_ID_INVALID;
	if (!drop_owned_capability(&running.thread_cap, "installed program thread")) goto cleanup;
	*out_process_cap = running.process_cap;
	running.process_cap = CAP_ID_INVALID;
	success = true;

cleanup:
	free(capv);
	free(path);
	if (output_owned) (void)drop_owned_capability(&output_cap, "installed program output");
	if (input_cap != CAP_ID_INVALID) (void)drop_owned_capability(&input_cap, "installed program input");
	if (executable.capability != CAP_ID_INVALID)
		(void)drop_owned_capability(&executable.capability, "installed executable");
	if (vfs.capability != CAP_ID_INVALID) (void)drop_owned_capability(&vfs.capability, "VFS");
	if (loaded.load_cap != CAP_ID_INVALID) (void)program_cancel(loaded.load_cap);
	if (!success && running.process_cap != CAP_ID_INVALID) {
		(void)process_kill(running.process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		(void)process_wait(running.process_cap, NULL);
	}
	return success;
}

bool installed_launch(const struct init_state* init, const char* file_name, const char* description, size_t argc,
		const char* const argv[], size_t capability_count, const struct program_capability_argument capabilities[],
		cap_id_t* out_process_cap) {
	return installed_launch_internal(init,
			file_name,
			description,
			argc,
			argv,
			capability_count,
			capabilities,
			CAP_ID_INVALID,
			BOOTSTRAP_INPUT_NONE,
			false,
			true,
			out_process_cap);
}

bool installed_launch_in_context(const struct init_state* init, cap_id_t context, const char* file_name,
		const char* description, size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap) {
	if (context == CAP_ID_INVALID) return false;
	return installed_launch_internal(init,
			file_name,
			description,
			argc,
			argv,
			capability_count,
			capabilities,
			context,
			BOOTSTRAP_INPUT_NONE,
			false,
			true,
			out_process_cap);
}

static bool wait_ready(cap_id_t ready, process_id_t pid, struct signal_message* message) {
	for (size_t attempt = 0u; attempt <= 200u; attempt++) {
		bool received = false;
		if (signal_read(ready, message, &received) != SYSCALL_STATUS_OK) return false;
		if (received) return message->sender == pid;
		if (attempt == 200u || sleep_ms(50u) != SYSCALL_STATUS_OK) return false;
	}
	return false;
}

bool bootstrap_launch_terminal(struct init_state* init, cap_id_t framebuffer, cap_id_t* out_process_cap) {
	struct self_info self = {0};
	struct signal_message message;
	process_id_t child = PROCESS_PID_INVALID;
	cap_id_t ready = CAP_ID_INVALID;
	char pid[32];
	bool success = false;

	if (init == NULL || framebuffer == CAP_ID_INVALID || out_process_cap == NULL ||
			*out_process_cap != CAP_ID_INVALID || init->terminal_cap != CAP_ID_INVALID ||
			init->terminal_pid != PROCESS_PID_INVALID)
		return false;
	if (process_self_info(&self) != SYSCALL_STATUS_OK || self.pid == PROCESS_PID_INVALID ||
			self.self_cap == CAP_ID_INVALID || snprintf(pid, sizeof(pid), "%llu", (unsigned long long)self.pid) <= 0 ||
			signal_create(&ready) != SYSCALL_STATUS_OK)
		goto done;
	const char* args[] = {pid};
	const struct program_capability_argument caps[TERMINAL_STARTUP_CAPABILITY_COUNT] = {
		[TERMINAL_STARTUP_FRAMEBUFFER] =
				{.capability = framebuffer, .rights = CAP_CALL | CAP_READ | CAP_WRITE | CAP_MAP},
		[TERMINAL_STARTUP_READY] = {.capability = ready, .rights = CAP_SIGNAL},
	};
	if (!bootstrap_launch_internal(init,
				"terminal.elf",
				"terminal",
				1u,
				args,
				TERMINAL_STARTUP_CAPABILITY_COUNT,
				caps,
				init->input_context_cap,
				BOOTSTRAP_INPUT_NONE,
				false,
				true,
				&child,
				out_process_cap))
		goto done;
	if (!wait_ready(ready, child, &message) ||
			init_terminal_accept_ready(init, self.self_cap, child, &message) != SYSCALL_STATUS_OK)
		goto done;
	success = true;

done:
	if (ready != CAP_ID_INVALID) (void)signal_destroy(ready);
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	return success;
}

static bool wait_vfs_binding(
		cap_id_t signal, process_id_t pid, cap_id_t binder, process_id_t manager, struct signal_message* message) {
	for (size_t attempt = 0u; attempt <= 200u; attempt++) {
		bool received = false;
		if (signal_read(signal, message, &received) != SYSCALL_STATUS_OK) return false;
		if (received && message->sender == pid && message->payload.args[0] == binder &&
				message->payload.args[2] == manager)
			return true;
		if (attempt == 200u || sleep_ms(50u) != SYSCALL_STATUS_OK) return false;
	}
	return false;
}

bool bootstrap_launch_vfs(struct init_state* init, cap_id_t* out_process_cap) {
	struct self_info self = {0};
	struct process_info_response child;
	struct signal_message message;
	cap_id_t ready = CAP_ID_INVALID, request = CAP_ID_INVALID, reply = CAP_ID_INVALID;
	char pid[32];
	bool success = false;
	if (init == NULL || out_process_cap == NULL || *out_process_cap != CAP_ID_INVALID ||
			init->host_environment_cap == CAP_ID_INVALID || init->vfs_mount_context_cap != CAP_ID_INVALID ||
			init->vfs_identity_request != CAP_ID_INVALID || init->vfs_identity_reply != CAP_ID_INVALID)
		return false;
	if (process_self_info(&self) != SYSCALL_STATUS_OK) return false;
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (self.pid == PROCESS_PID_INVALID || snprintf(pid, sizeof(pid), "%llu", (unsigned long long)self.pid) <= 0 ||
			signal_create(&ready) != SYSCALL_STATUS_OK)
		return false;
	if (signal_create(&request) != SYSCALL_STATUS_OK || signal_create(&reply) != SYSCALL_STATUS_OK) goto done;
	const char* args[] = {pid};
	const struct program_capability_argument caps[VFS_STARTUP_CAPABILITY_COUNT] = {
		[VFS_STARTUP_ENVIRONMENT] =
				{.capability = init->host_environment_cap, .rights = CAP_CALL | CAP_ALLOCATE | CAP_DERIVE},
		[VFS_STARTUP_READY] = {.capability = ready, .rights = CAP_SIGNAL},
		[VFS_STARTUP_IDENTITY_REQUEST] = {.capability = request, .rights = CAP_WAIT},
		[VFS_STARTUP_IDENTITY_REPLY] = {.capability = reply, .rights = CAP_SIGNAL},
	};
	if (!bootstrap_launch(init, "vfs.elf", "VFS", 1u, args, VFS_STARTUP_CAPABILITY_COUNT, caps, out_process_cap))
		goto done;
	if (process_get_info(*out_process_cap, &child) != SYSCALL_STATUS_OK || child.pid == PROCESS_PID_INVALID ||
			!wait_ready(ready, child.pid, &message) || message.payload.args[0] == CAP_ID_INVALID)
		goto done;
	init->vfs_mount_context_cap = message.payload.args[0];
	init->vfs_pid = child.pid;
	init->vfs_identity_request = request;
	init->vfs_identity_reply = reply;
	request = reply = CAP_ID_INVALID;
	success = true;
done:
	if (ready != CAP_ID_INVALID) (void)signal_destroy(ready);
	if (request != CAP_ID_INVALID) (void)signal_destroy(request);
	if (reply != CAP_ID_INVALID) (void)signal_destroy(reply);
	return success;
}

bool bootstrap_launch_identity_manager(struct init_state* init, cap_id_t* out_process_cap) {
	struct environment_info environment;
	struct self_info self = {0};
	struct process_info_response child;
	struct signal_message message;
	cap_id_t ready = CAP_ID_INVALID;
	char init_pid[32], provider_pid[32];
	const char* arguments[] = {init_pid, provider_pid, "boot/boot_identities.yaml"};
	bool success = false;

	if (init == NULL || out_process_cap == NULL || *out_process_cap != CAP_ID_INVALID ||
			init->context_manager_cap == CAP_ID_INVALID || init->context_manager_pid == PROCESS_PID_INVALID ||
			init->host_environment_cap == CAP_ID_INVALID || init->identity_public_cap != CAP_ID_INVALID ||
			init->identity_admin_cap != CAP_ID_INVALID || init->identity_binder_cap != CAP_ID_INVALID)
		return false;
	if (process_self_info(&self) != SYSCALL_STATUS_OK) goto done;
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (self.pid == PROCESS_PID_INVALID ||
			snprintf(init_pid, sizeof(init_pid), "%llu", (unsigned long long)self.pid) <= 0 ||
			snprintf(provider_pid, sizeof(provider_pid), "%llu", (unsigned long long)init->context_manager_pid) <= 0 ||
			environment_get_info(init->host_environment_cap, &environment) != SYSCALL_STATUS_OK ||
			environment.id == ENVIRONMENT_ID_INVALID)
		goto done;

	if (signal_create(&ready) != SYSCALL_STATUS_OK) goto done;

	const struct program_capability_argument capabilities[IDENTITY_STARTUP_CAPABILITY_COUNT] = {
		[IDENTITY_STARTUP_CONTEXT_PROVIDER] = {.capability = init->context_manager_cap, .rights = CAP_CALL},
		[IDENTITY_STARTUP_ENVIRONMENT] =
				{.capability = init->host_environment_cap, .rights = IDENTITY_CONTEXT_PROOF_RIGHTS},
		[IDENTITY_STARTUP_READY] = {.capability = ready, .rights = CAP_SIGNAL},
	};
	if (!bootstrap_launch(init,
				"identity_manager.elf",
				"identity manager",
				3u,
				arguments,
				IDENTITY_STARTUP_CAPABILITY_COUNT,
				capabilities,
				out_process_cap))
		goto done;
	if (process_get_info(*out_process_cap, &child) != SYSCALL_STATUS_OK || child.pid == PROCESS_PID_INVALID ||
			!wait_ready(ready, child.pid, &message) || message.payload.args[0] == CAP_ID_INVALID ||
			message.payload.args[1] == CAP_ID_INVALID || message.payload.args[2] == CAP_ID_INVALID ||
			message.payload.args[0] == message.payload.args[1] || message.payload.args[0] == message.payload.args[2] ||
			message.payload.args[1] == message.payload.args[2] || message.payload.args[3] != environment.id)
		goto done;

	syscall_status_t binding =
			init_bind_root_group(message.payload.args[0], message.payload.args[2], context_get_capability());
	if (binding == SYSCALL_STATUS_OK)
		binding = init_bind_input_group(message.payload.args[0], message.payload.args[2], init->input_context_cap);
	if (binding == SYSCALL_STATUS_OK && init->device_admin_context_cap != CAP_ID_INVALID)
		binding = init_bind_device_admin(
				message.payload.args[0], message.payload.args[2], init->device_admin_context_cap);
	if (binding != SYSCALL_STATUS_OK) {
		printf("init: failed to bind system groups: %u\n", (unsigned)binding);
		(void)cap_drop(message.payload.args[0]);
		(void)cap_drop(message.payload.args[1]);
		(void)cap_drop(message.payload.args[2]);
		goto done;
	}

	cap_id_t vfs_binder = CAP_ID_INVALID;
	struct signal_send_response sent;
	struct signal_message bound;
	if (init->vfs_pid == PROCESS_PID_INVALID || init->vfs_identity_request == CAP_ID_INVALID ||
			init->vfs_identity_reply == CAP_ID_INVALID ||
			cap_delegate(message.payload.args[2], init->vfs_pid, IDENTITY_BINDER_RIGHTS, &vfs_binder) !=
					SYSCALL_STATUS_OK ||
			signal_send(init->vfs_identity_request, vfs_binder, child.pid, 0u, 0u, SIGNAL_SEND_FLAG_NONE, &sent) !=
					SYSCALL_STATUS_OK ||
			!wait_vfs_binding(init->vfs_identity_reply, init->vfs_pid, vfs_binder, child.pid, &bound) ||
			bound.payload.args[1] != SYSCALL_STATUS_OK) {
		if (vfs_binder != CAP_ID_INVALID) (void)cap_revoke(vfs_binder, 0u);
		(void)cap_drop(message.payload.args[0]);
		(void)cap_drop(message.payload.args[1]);
		(void)cap_drop(message.payload.args[2]);
		goto done;
	}

	init->identity_public_cap = message.payload.args[0];
	init->identity_admin_cap = message.payload.args[1];
	init->identity_binder_cap = message.payload.args[2];
	printf("init: identity manager ready for environment %llu\n", (unsigned long long)environment.id);
	success = true;

done:
	if (ready != CAP_ID_INVALID) (void)signal_destroy(ready);
	if (!success) printf("init: identity manager startup failed\n");
	return success;
}

bool installed_launch_session_manager(struct init_state* init, cap_id_t* out_process_cap) {
	struct self_info self = {0};
	struct process_info_response child;
	struct environment_info environment;
	struct signal_message message;
	cap_id_t ready = CAP_ID_INVALID;
	char init_pid[32], provider_pid[32];
	bool success = false;

	if (init == NULL || out_process_cap == NULL || *out_process_cap != CAP_ID_INVALID ||
			init->context_manager_cap == CAP_ID_INVALID || init->context_manager_pid == PROCESS_PID_INVALID ||
			init->host_environment_cap == CAP_ID_INVALID || init->identity_admin_cap == CAP_ID_INVALID ||
			init->identity_binder_cap == CAP_ID_INVALID)
		return false;

	if (process_self_info(&self) != SYSCALL_STATUS_OK) goto done;
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (self.pid == PROCESS_PID_INVALID || self.self_cap == CAP_ID_INVALID ||
			snprintf(init_pid, sizeof(init_pid), "%llu", (unsigned long long)self.pid) <= 0 ||
			snprintf(provider_pid, sizeof(provider_pid), "%llu", (unsigned long long)init->context_manager_pid) <= 0 ||
			environment_get_info(init->host_environment_cap, &environment) != SYSCALL_STATUS_OK ||
			environment.id == ENVIRONMENT_ID_INVALID || init_session_prepare(init, self.pid) != SYSCALL_STATUS_OK ||
			signal_create(&ready) != SYSCALL_STATUS_OK)
		goto done;

	const char* arguments[] = {init_pid, provider_pid, "etc/session_credentials.yaml"};
	const struct program_capability_argument capabilities[SESSION_STARTUP_CAPABILITY_COUNT] = {
		[SESSION_STARTUP_CONTEXT_PROVIDER] = {.capability = init->context_manager_cap, .rights = CAP_CALL},
		[SESSION_STARTUP_ENVIRONMENT] =
				{.capability = init->session_environment_cap, .rights = SESSION_STARTUP_ENVIRONMENT_RIGHTS},
		[SESSION_STARTUP_SESSIONS_DOMAIN] =
				{.capability = init->session_domain_cap, .rights = SESSION_STARTUP_DOMAIN_RIGHTS},
		[SESSION_STARTUP_IDENTITY_BINDER] = {.capability = init->identity_binder_cap, .rights = IDENTITY_BINDER_RIGHTS},
		[SESSION_STARTUP_READY] = {.capability = ready, .rights = CAP_SIGNAL},
	};
	if (!installed_launch(init,
				"session_manager.elf",
				"session manager",
				3u,
				arguments,
				SESSION_STARTUP_CAPABILITY_COUNT,
				capabilities,
				out_process_cap))
		goto done;

	if (process_get_info(*out_process_cap, &child) != SYSCALL_STATUS_OK || child.pid == PROCESS_PID_INVALID ||
			!wait_ready(ready, child.pid, &message) ||
			init_session_accept_ready(init, self.self_cap, child.pid, environment.id, &message) != SYSCALL_STATUS_OK)
		goto done;
	printf("init: session manager ready for environment %llu\n", (unsigned long long)environment.id);
	success = true;

done:
	if (ready != CAP_ID_INVALID) (void)signal_destroy(ready);
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (!success) {
		(void)init_session_cleanup(init);
		printf("init: session manager startup failed\n");
	}
	return success;
}

bool installed_launch_terminal_session(const struct init_state* init, const char* file_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap) {
	return installed_launch_internal(init,
			file_name,
			description,
			argc,
			argv,
			capability_count,
			capabilities,
			CAP_ID_INVALID,
			BOOTSTRAP_INPUT_TERMINAL,
			false,
			true,
			out_process_cap);
}

bool installed_launch_interactive(const struct init_state* init, const char* file_name, const char* description,
		size_t argc, const char* const argv[], size_t capability_count,
		const struct program_capability_argument capabilities[], cap_id_t* out_process_cap) {
	return installed_launch_internal(init,
			file_name,
			description,
			argc,
			argv,
			capability_count,
			capabilities,
			CAP_ID_INVALID,
			BOOTSTRAP_INPUT_TTY_SESSION,
			true,
			false,
			out_process_cap);
}
