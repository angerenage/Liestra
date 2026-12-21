#include "../src/lifecycle.h"

#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>

#include <base/startup.h>

#include <system/capability.h>
#include <system/process.h>
#include <runtime/context.h>
#include <runtime/context_manager.h>
#include <runtime/program.h>
#include <runtime/registry.h>

#include <criterion/criterion.h>

#include "../src/load_plan.h"
#include "../src/startup.h"

static syscall_status_t conditional_status;
static syscall_status_t terminal_status;
static size_t conditional_calls;
static size_t terminal_calls;
static size_t drop_calls;
static cap_id_t dropped_cap;
static syscall_status_t run_status;
static size_t run_calls;
static size_t revoke_calls;
static cap_id_t revoked_caps[8];
static cap_id_t dropped_caps[8];
static size_t delegate_calls;
static size_t call_response_size;
static struct loader_v1_run_response call_response;
static size_t kill_calls;
static size_t wait_calls;
static size_t registry_workers_started;
static size_t loader_calls_active;
static size_t loader_calls_max_active;
static bool registry_concurrency_test;
static bool load_test;
static syscall_status_t load_status;
static syscall_status_t self_status;
static size_t self_calls;
static size_t load_calls;
static size_t failed_delegate;
static cap_id_t foreign_cap;
static cap_id_t delegate_sources[8];
static cap_rights_t delegate_rights[8];
static process_id_t delegate_targets[8];
static cap_id_t request_file;
static cap_id_t request_domain;
static cap_id_t request_context;
static cap_rights_t request_context_rights;
static syscall_status_t capability_validation_status;
static bool capability_validation_result;
static size_t capability_validation_calls;
static cap_id_t validated_process;
static cap_id_t validated_capability;
static cap_rights_t validated_rights;

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object_id) {
	(void)endpoint;
	(void)object_id;
	terminal_calls++;
	return terminal_status;
}

syscall_status_t cap_unpublish_if_unused(channel_id_t endpoint, uint64_t object_id) {
	(void)endpoint;
	(void)object_id;
	conditional_calls++;
	return conditional_status;
}

syscall_status_t cap_drop(cap_id_t cap) {
	size_t index = __atomic_fetch_add(&drop_calls, 1u, __ATOMIC_RELAXED);
	if (index < sizeof(dropped_caps) / sizeof(dropped_caps[0])) dropped_caps[index] = cap;
	__atomic_store_n(&dropped_cap, cap, __ATOMIC_RELAXED);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	size_t index = delegate_calls++;
	if (index < sizeof(delegate_sources) / sizeof(delegate_sources[0])) {
		delegate_sources[index] = source;
		delegate_targets[index] = target;
		delegate_rights[index] = rights;
	}
	if (index == failed_delegate) {
		*out = CAP_ID_INVALID;
		return SYSCALL_STATUS_DENIED;
	}
	*out = 100u + index;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_self_info(struct self_info* out_info) {
	(void)__atomic_add_fetch(&self_calls, 1u, __ATOMIC_RELAXED);
	if (self_status != SYSCALL_STATUS_OK) return self_status;
	*out_info = (struct self_info){
		.pid = 20u, .self_cap = 21u, .address_space_cap = 22u, .main_thread_cap = 23u, .domain_cap = 24u
	};
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t cap, bool* out_valid) {
	*out_valid = cap != foreign_cap;
	return SYSCALL_STATUS_OK;
}

cap_id_t context_get_capability(void) {
	return 25u;
}

syscall_status_t context_get_info(cap_id_t context_cap, struct context_info* out) {
	if ((context_cap != 25u && context_cap != 26u) || out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = (struct context_info){.default_rights = context_cap == 25u ? CONTEXT_DEFAULT_RIGHTS : CAP_CALL | CAP_READ};
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_capability(
		cap_id_t process_cap, cap_id_t capability, cap_rights_t rights, bool* out_valid) {
	validated_process = process_cap;
	validated_capability = capability;
	validated_rights = rights;
	capability_validation_calls++;
	*out_valid = capability_validation_result;
	return capability_validation_status;
}

syscall_status_t cap_call(cap_id_t cap, const void* request, size_t request_size, void* response,
		size_t response_capacity, size_t* result_value) {
	(void)cap;
	if (load_test) {
		struct loader_v1_load_request load;
		const struct loader_v1_load_response response_value = {.load_cap = 60u, .process_id = 61u};
		cr_assert_geq(request_size, sizeof(load));
		memcpy(&load, request, sizeof(load));
		cr_assert_eq(load.header.op, LOADER_V1_OP_LOAD);
		cr_assert_eq(request_size, sizeof(load) + load.name_size);
		request_file = load.file_cap;
		request_domain = load.domain_cap;
		request_context = load.context_cap;
		request_context_rights = load.context_rights;
		load_calls++;
		if (load_status != SYSCALL_STATUS_OK) return load_status;
		cr_assert_geq(response_capacity, sizeof(response_value));
		memcpy(response, &response_value, sizeof(response_value));
		if (result_value != NULL) *result_value = sizeof(response_value);
		return SYSCALL_STATUS_OK;
	}
	if (registry_concurrency_test) {
		const struct loader_v1_load_response load_response = {
			.load_cap = 60u,
			.process_id = 61u,
		};
		while (__atomic_load_n(&registry_workers_started, __ATOMIC_ACQUIRE) != 2u) sched_yield();
		size_t active = __atomic_add_fetch(&loader_calls_active, 1u, __ATOMIC_ACQ_REL);
		size_t maximum = __atomic_load_n(&loader_calls_max_active, __ATOMIC_ACQUIRE);
		while (active > maximum &&
				!__atomic_compare_exchange_n(
						&loader_calls_max_active, &maximum, active, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		}
		for (size_t i = 0u; i < 1000u; i++) sched_yield();
		(void)__atomic_sub_fetch(&loader_calls_active, 1u, __ATOMIC_ACQ_REL);
		cr_assert_geq(response_capacity, sizeof(load_response));
		memcpy(response, &load_response, sizeof(load_response));
		if (result_value != NULL) *result_value = sizeof(load_response);
		return SYSCALL_STATUS_OK;
	}
	const struct loader_v1_run_request* run = request;
	cr_assert_geq(request_size, sizeof(*run));
	cr_assert_eq(run->header.op, LOADER_V1_OP_RUN);
	cr_assert_eq(run->capc, PROCESS_STARTUP_CAP_COUNT);
	cr_assert_eq(run->argc, 0u);
	cr_assert_eq(request_size, sizeof(*run) + run->capc * sizeof(struct loader_v1_capability_argument));
	cr_assert_geq(response_capacity, sizeof(call_response));
	memcpy(response, &call_response, call_response_size);
	if (result_value != NULL) *result_value = call_response_size;
	return SYSCALL_STATUS_OK;
}

struct registry_call_result registry_acquire(
		const struct registry_protocol_query* query, const char* service, struct registry_service_handle* out_handle) {
	(void)query;
	if (registry_concurrency_test || load_test) {
		*out_handle = (struct registry_service_handle){
			.owner = 50u,
			.capability = 51u,
		};
		(void)strlcpy(out_handle->info.selector.service, service, sizeof(out_handle->info.selector.service));
		return (struct registry_call_result){
			.status = REGISTRY_STATUS_OK,
			.transport_status = SYSCALL_STATUS_OK,
		};
	}
	(void)service;
	(void)out_handle;
	return (struct registry_call_result){
		.status = REGISTRY_STATUS_NOT_FOUND,
		.transport_status = SYSCALL_STATUS_OK,
	};
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	(void)rights;
	if (revoke_calls < sizeof(revoked_caps) / sizeof(revoked_caps[0])) revoked_caps[revoke_calls] = cap;
	revoke_calls++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_run(
		cap_id_t process_cap, uintptr_t entry, const void* argument, size_t argument_size, cap_id_t* out_thread_cap) {
	(void)process_cap;
	(void)entry;
	(void)argument;
	(void)argument_size;
	run_calls++;
	if (run_status == SYSCALL_STATUS_OK) *out_thread_cap = 91u;
	return run_status;
}

syscall_status_t process_kill(cap_id_t cap, uintptr_t exit_code) {
	(void)cap;
	(void)exit_code;
	kill_calls++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_wait(cap_id_t cap, uintptr_t* out_exit_code) {
	(void)cap;
	(void)out_exit_code;
	wait_calls++;
	return SYSCALL_STATUS_OK;
}

static void reset_unpublish_mocks(void) {
	conditional_status = SYSCALL_STATUS_FAILED;
	terminal_status = SYSCALL_STATUS_FAILED;
	conditional_calls = 0u;
	terminal_calls = 0u;
	drop_calls = 0u;
	dropped_cap = CAP_ID_INVALID;
	run_status = SYSCALL_STATUS_FAILED;
	run_calls = 0u;
	revoke_calls = 0u;
	memset(revoked_caps, 0, sizeof(revoked_caps));
	memset(dropped_caps, 0, sizeof(dropped_caps));
	delegate_calls = 0u;
	call_response_size = 0u;
	call_response = (struct loader_v1_run_response){
		.process_cap = CAP_ID_INVALID,
		.thread_cap = CAP_ID_INVALID,
	};
	kill_calls = 0u;
	wait_calls = 0u;
	registry_workers_started = 0u;
	loader_calls_active = 0u;
	loader_calls_max_active = 0u;
	registry_concurrency_test = false;
	load_test = false;
	load_status = SYSCALL_STATUS_OK;
	self_status = SYSCALL_STATUS_OK;
	self_calls = load_calls = 0u;
	failed_delegate = SIZE_MAX;
	foreign_cap = CAP_ID_INVALID;
	request_file = request_domain = CAP_ID_INVALID;
	request_context = CAP_ID_INVALID;
	request_context_rights = 0u;
	memset(delegate_sources, 0, sizeof(delegate_sources));
	memset(delegate_targets, 0, sizeof(delegate_targets));
	memset(delegate_rights, 0, sizeof(delegate_rights));
	capability_validation_status = SYSCALL_STATUS_OK;
	capability_validation_result = true;
	capability_validation_calls = 0u;
	validated_process = CAP_ID_INVALID;
	validated_capability = CAP_ID_INVALID;
	validated_rights = 0u;
}

static void* concurrent_program_load(void* argument) {
	struct program_load_result result;
	(void)argument;
	(void)__atomic_add_fetch(&registry_workers_started, 1u, __ATOMIC_ACQ_REL);
	cr_assert_eq(program_load("concurrent", 1u, "program", sizeof("program") - 1u, &result), SYSCALL_STATUS_OK);
	return NULL;
}

Test(loader_lifecycle, abandoned_load_is_discardable_only_after_conditional_unpublish) {
	struct loader_loaded_program program = {.load_cap = 7u};

	reset_unpublish_mocks();
	cr_assert_not(loader_unpublish_abandoned(3u, &program));
	cr_assert_eq(program.load_cap, 7u);
	cr_assert_eq(conditional_calls, 1u);
	cr_assert_eq(terminal_calls, 0u);

	conditional_status = SYSCALL_STATUS_OK;
	cr_assert(loader_unpublish_abandoned(3u, &program));
	cr_assert_eq(program.load_cap, CAP_ID_INVALID);
	cr_assert_eq(conditional_calls, 2u);
	cr_assert_eq(terminal_calls, 0u);
}

Test(loader_lifecycle, terminal_run_and_cancel_cleanup_remains_unconditional) {
	struct loader_loaded_program program = {.load_cap = 8u};

	reset_unpublish_mocks();
	terminal_status = SYSCALL_STATUS_OK;
	cr_assert_eq(loader_unpublish_terminal(4u, &program), SYSCALL_STATUS_OK);
	cr_assert_eq(program.load_cap, CAP_ID_INVALID);
	cr_assert_eq(terminal_calls, 1u);
	cr_assert_eq(conditional_calls, 0u);
}

Test(loader_lifecycle, successful_run_releases_process_control_and_program_state) {
	struct loader_loaded_program* program = calloc(1u, sizeof(*program));
	cr_assert_not_null(program);
	program->process_cap = 19u;

	reset_unpublish_mocks();
	loader_release_program(program);
	cr_assert_eq(drop_calls, 1u);
	cr_assert_eq(dropped_cap, 19u);
}

Test(loader_lifecycle, page_rounding_rejects_merged_write_and_execute_permissions) {
	const struct loader_elf_segment_layout segments[] = {
		{.vaddr = 0x1000u, .memsz = 0x800u, .access = MEMORY_ACCESS_READ | MEMORY_ACCESS_EXEC},
		{.vaddr = 0x1800u, .memsz = 0x800u, .access = MEMORY_ACCESS_READ | MEMORY_ACCESS_WRITE},
	};
	struct loader_elf_load_plan plan = {0};

	cr_assert_eq(loader_elf_plan_create(segments, 2u, 0x1000u, &plan), LOADER_ELF_PLAN_BAD_LAYOUT);
	cr_assert_null(plan.regions);
	cr_assert_null(plan.runs);
}

Test(loader_lifecycle, process_run_failure_still_consumes_the_prepared_program) {
	struct loader_loaded_program program = {
		.process_cap = 19u,
		.context_cap = 20u,
		.context_rights = CAP_CALL | CAP_READ,
		.entry = 0x4000u,
	};
	const uint8_t startup = 1u;
	cap_id_t thread_cap = CAP_ID_INVALID;

	reset_unpublish_mocks();
	cr_assert_eq(loader_run_process(&program, &startup, sizeof(startup), &thread_cap), SYSCALL_STATUS_FAILED);
	cr_assert(program.started);
	cr_assert_eq(run_calls, 1u);
	cr_assert_eq(thread_cap, CAP_ID_INVALID);
	cr_assert_eq(loader_run_process(&program, &startup, sizeof(startup), &thread_cap), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(run_calls, 1u);
}

Test(loader_lifecycle, revoked_context_prevents_run) {
	struct loader_loaded_program program = {
		.process_cap = 19u,
		.context_cap = 20u,
		.context_rights = CAP_CALL | CAP_READ,
		.entry = 0x4000u,
	};
	const uint8_t startup = 1u;
	cap_id_t thread_cap = CAP_ID_INVALID;

	reset_unpublish_mocks();
	capability_validation_result = false;
	run_status = SYSCALL_STATUS_OK;
	cr_assert_eq(loader_run_process(&program, &startup, sizeof(startup), &thread_cap), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_not(program.started);
	cr_assert_eq(thread_cap, CAP_ID_INVALID);
	cr_assert_eq(run_calls, 0u);
	cr_assert_eq(capability_validation_calls, 1u);
	cr_assert_eq(validated_process, program.process_cap);
	cr_assert_eq(validated_capability, program.context_cap);
	cr_assert_eq(validated_rights, program.context_rights);
}

Test(loader_lifecycle, unpublished_run_results_revoke_every_caller_grant) {
	struct loader_v1_run_response response = {
		.process_cap = 31u,
		.thread_cap = 32u,
	};

	reset_unpublish_mocks();
	loader_revoke_run_response(&response);
	cr_assert_eq(revoke_calls, 2u);
	cr_assert_eq(revoked_caps[0], 32u);
	cr_assert_eq(revoked_caps[1], 31u);
	cr_assert_eq(response.process_cap, CAP_ID_INVALID);
	cr_assert_eq(response.thread_cap, CAP_ID_INVALID);
}

Test(loader_lifecycle, malformed_successful_run_cleans_returned_and_startup_grants) {
	const struct program_load_result load = {
		.load_cap = 9u,
		.process_id = 10u,
	};
	const struct program_capability_argument capv[PROCESS_STARTUP_CAP_COUNT] = {
		{.capability = 1u, .rights = CAP_READ},
		{.capability = 2u, .rights = CAP_WRITE},
		{.capability = 3u, .rights = CAP_WRITE},
		{.capability = 4u, .rights = CAP_READ},
		{.capability = 5u, .rights = REGISTRY_PUBLICATION_RIGHTS},
	};
	struct program_run_result result;

	reset_unpublish_mocks();
	call_response = (struct loader_v1_run_response){
		.process_cap = 201u,
		.thread_cap = 202u,
	};
	call_response_size = offsetof(struct loader_v1_run_response, thread_cap);
	cr_assert_eq(program_run(&load, 0u, NULL, PROCESS_STARTUP_CAP_COUNT, capv, &result), SYSCALL_STATUS_FAILED);
	cr_assert_eq(result.process_cap, CAP_ID_INVALID);
	cr_assert_eq(result.thread_cap, CAP_ID_INVALID);
	cr_assert_eq(delegate_calls, PROCESS_STARTUP_CAP_COUNT);
	cr_assert_eq(revoke_calls, PROCESS_STARTUP_CAP_COUNT);
	for (size_t i = 0u; i < PROCESS_STARTUP_CAP_COUNT; i++) cr_assert_eq(revoked_caps[i], 100u + i);
	cr_assert_eq(kill_calls, 1u);
	cr_assert_eq(wait_calls, 1u);
	cr_assert_eq(drop_calls, 1u);
	cr_assert_eq(dropped_caps[0], 201u);
}

Test(loader_lifecycle, startup_prepends_loaded_name_to_arguments) {
	struct loader_loaded_program program = {.name = "program.elf"};
	cap_id_t caps[PROCESS_STARTUP_CAP_COUNT] = {0};
	struct process_startup_info* startup = NULL;
	const char arguments[] = "--flag\0value";
	const char expected[] = "program.elf\0--flag\0value";

	cr_assert_eq(loader_startup_create(
						 &program, 2u, arguments, sizeof(arguments), PROCESS_STARTUP_CAP_COUNT, caps, &startup),
			SYSCALL_STATUS_OK);
	cr_assert_eq(startup->argc, 3u);
	cr_assert_eq(startup->argv_size, sizeof(expected));
	cr_assert_eq(memcmp((const char*)startup + startup->argv_offset, expected, sizeof(expected)), 0);
	free(startup);
	startup = NULL;
	cr_assert_eq(loader_startup_create(&program, 0u, NULL, 0u, PROCESS_STARTUP_CAP_COUNT, caps, &startup),
			SYSCALL_STATUS_OK);
	cr_assert_eq(startup->argc, 1u);
	cr_assert_str_eq((const char*)startup + startup->argv_offset, "program.elf");
	free(startup);
	cr_assert_eq(loader_startup_create(&program, 1u, "unterminated", 12u, PROCESS_STARTUP_CAP_COUNT, caps, &startup),
			SYSCALL_STATUS_BAD_ARGUMENT);
}

Test(loader_lifecycle, concurrent_loads_serialize_cache_resolution_and_use) {
	pthread_t first;
	pthread_t second;

	reset_unpublish_mocks();
	registry_concurrency_test = true;
	cr_assert_eq(pthread_create(&first, NULL, concurrent_program_load, NULL), 0);
	cr_assert_eq(pthread_create(&second, NULL, concurrent_program_load, NULL), 0);
	cr_assert_eq(pthread_join(first, NULL), 0);
	cr_assert_eq(pthread_join(second, NULL), 0);
	cr_assert_eq(loader_calls_max_active, 1u);
	registry_concurrency_test = false;
}

Test(loader_lifecycle, load_uses_callers_domain_and_context) {
	struct program_load_result result;
	reset_unpublish_mocks();
	load_test = true;
	cr_assert_eq(program_load("domain", 1u, "test", 4u, &result), SYSCALL_STATUS_OK);
	cr_assert_eq(self_calls, 1u);
	cr_assert_eq(load_calls, 1u);
	cr_assert_eq(delegate_calls, 3u);
	cr_assert_eq(delegate_sources[0], 1u);
	cr_assert_eq(delegate_sources[1], 24u);
	cr_assert_eq(delegate_targets[1], 50u);
	cr_assert_eq(delegate_rights[1], LOADER_V1_DOMAIN_CAP_RIGHTS);
	cr_assert_eq(delegate_sources[2], 25u);
	cr_assert_eq(delegate_targets[2], 50u);
	cr_assert_eq(delegate_rights[2], CONTEXT_DEFAULT_RIGHTS);
	cr_assert_eq(request_file, 100u);
	cr_assert_eq(request_domain, 101u);
	cr_assert_eq(request_context, 102u);
	cr_assert_eq(request_context_rights, CONTEXT_DEFAULT_RIGHTS);
	cr_assert_eq(revoke_calls, 2u);
	cr_assert_eq(revoked_caps[0], 100u);
	cr_assert_eq(revoked_caps[1], 101u);
	cr_assert_eq(drop_calls, 4u);
	cr_assert_eq(dropped_caps[0], 24u);
	cr_assert_eq(dropped_caps[1], 23u);
	cr_assert_eq(dropped_caps[2], 22u);
	cr_assert_eq(dropped_caps[3], 21u);
	cr_assert_eq(result.process_id, 61u);
}

Test(loader_lifecycle, load_uses_explicit_context_and_scopes_intermediate_grant) {
	struct program_load_result result;
	reset_unpublish_mocks();
	load_test = true;
	cr_assert_eq(program_load_with_context("domain", 26u, 1u, "test", 4u, &result), SYSCALL_STATUS_OK);
	cr_assert_eq(delegate_sources[2], 26u);
	cr_assert_eq(delegate_rights[2], CAP_CALL | CAP_READ | CAP_DELEGATE);
	cr_assert_eq(request_context, 102u);
	cr_assert_eq(request_context_rights, CAP_CALL | CAP_READ);
	cr_assert_eq(revoke_calls, 2u);
}

Test(loader_lifecycle, explicit_domain_load_does_not_consume_source_grants) {
	struct program_load_result result;
	reset_unpublish_mocks();
	load_test = true;
	cr_assert_eq(program_load_in_domain("domain", 70u, 1u, "test", 4u, &result), SYSCALL_STATUS_OK);
	cr_assert_eq(self_calls, 0u);
	cr_assert_eq(delegate_sources[1], 70u);
	cr_assert_eq(request_domain, 101u);
	cr_assert_eq(revoke_calls, 2u);
	cr_assert_eq(drop_calls, 0u);
}

Test(loader_lifecycle, load_uses_explicit_domain_and_context) {
	struct program_load_result result;
	reset_unpublish_mocks();
	load_test = true;
	cr_assert_eq(program_load_in_domain_with_context("domain", 70u, 26u, 1u, "test", 4u, &result), SYSCALL_STATUS_OK);
	cr_assert_eq(self_calls, 0u);
	cr_assert_eq(delegate_sources[1], 70u);
	cr_assert_eq(delegate_sources[2], 26u);
	cr_assert_eq(request_context_rights, CAP_CALL | CAP_READ);
	cr_assert_eq(drop_calls, 0u);
}

Test(loader_lifecycle, load_requires_a_context_grant_owned_by_the_caller) {
	struct program_load_result result;
	reset_unpublish_mocks();
	load_test = true;
	foreign_cap = 26u;
	cr_assert_eq(program_load_in_domain_with_context("domain", 70u, foreign_cap, 1u, "test", 4u, &result),
			SYSCALL_STATUS_DENIED);
	cr_assert_eq(result.load_cap, CAP_ID_INVALID);
	cr_assert_eq(delegate_calls, 0u);
	cr_assert_eq(load_calls, 0u);
}

Test(loader_lifecycle, failed_domain_delegation_retracts_file_grant) {
	struct program_load_result result;
	reset_unpublish_mocks();
	load_test = true;
	failed_delegate = 1u;
	cr_assert_eq(program_load("domain", 1u, "test", 4u, &result), SYSCALL_STATUS_DENIED);
	cr_assert_eq(load_calls, 0u);
	cr_assert_eq(revoke_calls, 1u);
	cr_assert_eq(revoked_caps[0], 100u);
	cr_assert_eq(drop_calls, 4u);
	cr_assert_eq(result.load_cap, CAP_ID_INVALID);
}

Test(loader_lifecycle, failed_load_retracts_intermediate_grants) {
	struct program_load_result result;
	reset_unpublish_mocks();
	load_test = true;
	load_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(program_load_in_domain("domain", 70u, 1u, "test", 4u, &result), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(load_calls, 1u);
	cr_assert_eq(revoke_calls, 3u);
	cr_assert_eq(revoked_caps[0], 102u);
	cr_assert_eq(revoked_caps[1], 100u);
	cr_assert_eq(revoked_caps[2], 101u);
	cr_assert_eq(result.load_cap, CAP_ID_INVALID);
}

Test(loader_lifecycle, failed_self_query_does_not_delegate_or_load) {
	struct program_load_result result;
	reset_unpublish_mocks();
	load_test = true;
	self_status = SYSCALL_STATUS_FAILED;
	cr_assert_eq(program_load("domain", 1u, "test", 4u, &result), SYSCALL_STATUS_FAILED);
	cr_assert_eq(delegate_calls, 0u);
	cr_assert_eq(load_calls, 0u);
	cr_assert_eq(result.load_cap, CAP_ID_INVALID);
}

Test(loader_lifecycle, startup_capabilities_require_exact_child_grants) {
	struct loader_v1_capability_argument capabilities[] = {
		{.capability = 70u, .rights = CAP_CALL | CAP_READ},
		{.capability = CAP_ID_INVALID, .rights = 0u},
	};

	reset_unpublish_mocks();
	cr_assert_eq(loader_validate_capability_grant(19u, 70u, LOADER_V1_FILE_CAP_RIGHTS), SYSCALL_STATUS_OK);
	cr_assert_eq(loader_validate_startup_capabilities(19u, capabilities, 2u), SYSCALL_STATUS_OK);
	cr_assert_eq(capability_validation_calls, 2u);

	capability_validation_result = false;
	cr_assert_eq(loader_validate_startup_capabilities(19u, capabilities, 2u), SYSCALL_STATUS_BAD_ARGUMENT);
	capabilities[0].capability = CAP_ID_INVALID;
	cr_assert_eq(loader_validate_startup_capabilities(19u, capabilities, 2u), SYSCALL_STATUS_BAD_ARGUMENT);
	capabilities[0].rights = 0u;
	capabilities[1] = (struct loader_v1_capability_argument){.capability = 71u, .rights = 0u};
	cr_assert_eq(loader_validate_startup_capabilities(19u, capabilities, 2u), SYSCALL_STATUS_BAD_ARGUMENT);
}
