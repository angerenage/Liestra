#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <base/cap.h>
#include <base/syscall.h>

#include <system/display.h>
#include <runtime/context.h>
#include <runtime/filesystem.h>
#include <runtime/registry.h>
#include <runtime/stream.h>

static pthread_mutex_t test_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t test_condition = PTHREAD_COND_INITIALIZER;
static bool write_entered;
static bool release_write;
static unsigned unavailable_writes, stream_write_calls;
static cap_id_t dropped[32];
static size_t dropped_count;
static size_t registry_info_calls;
static process_id_t last_delegate_target;
static cap_id_t last_context_source;
static size_t context_revoke_count;
static bool block_registry_call;
static bool registry_call_entered;
static bool release_registry_call;

bool display_test_replacing_standard_streams(void);
bool registry_test_replacing_capability(void);

static size_t drop_count(cap_id_t capability) {
	size_t count = 0u;

	pthread_mutex_lock(&test_lock);
	for (size_t index = 0u; index < dropped_count; index++)
		if (dropped[index] == capability) count++;
	pthread_mutex_unlock(&test_lock);
	return count;
}

syscall_status_t cap_drop(cap_id_t capability) {
	pthread_mutex_lock(&test_lock);
	if (dropped_count < sizeof(dropped) / sizeof(dropped[0])) dropped[dropped_count++] = capability;
	pthread_mutex_unlock(&test_lock);
	return SYSCALL_STATUS_OK;
}

syscall_status_t sleep_ms(size_t milliseconds) {
	(void)milliseconds;
	return SYSCALL_STATUS_OK;
}

syscall_status_t stream_read(cap_id_t stream_cap, void* data, size_t capacity, size_t* out_read) {
	(void)stream_cap;
	(void)data;
	(void)capacity;
	if (out_read != NULL) *out_read = 0u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t stream_write(cap_id_t stream_cap, const void* data, size_t size, size_t* out_written) {
	(void)stream_cap;
	(void)data;
	pthread_mutex_lock(&test_lock);
	stream_write_calls++;
	if (unavailable_writes != 0u) {
		unavailable_writes--;
		pthread_mutex_unlock(&test_lock);
		return SYSCALL_STATUS_UNAVAILABLE;
	}
	write_entered = true;
	pthread_cond_broadcast(&test_condition);
	while (!release_write) pthread_cond_wait(&test_condition, &test_lock);
	pthread_mutex_unlock(&test_lock);
	if (out_written != NULL) *out_written = size;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t capability, bool* out_valid) {
	*out_valid = capability == 60u || capability == 61u || capability == 70u;
	return SYSCALL_STATUS_OK;
}

/* Static factory workers are tested separately from runtime state replacement. */
syscall_status_t registry_static_factory_create(
		process_id_t registry_pid, cap_id_t service, cap_rights_t rights, cap_id_t* out_factory) {
	(void)registry_pid;
	(void)service;
	(void)rights;
	*out_factory = CAP_ID_INVALID;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out_capability) {
	bool context = rights == REGISTRY_CONTEXT_PROOF_RIGHTS || rights == REGISTRY_ACQUIRE_CONTEXT_RIGHTS;
	last_delegate_target = target;
	if (context) last_context_source = source;
	if (out_capability != NULL) *out_capability = context ? 301u : (rights == CAP_CALL ? 302u : 300u);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t capability, cap_rights_t rights) {
	(void)rights;
	if (capability == 301u) context_revoke_count++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_call(cap_id_t capability, const void* request, size_t request_size, void* response,
		size_t response_capacity, size_t* result_value) {
	const struct registry_request_header* header = request;

	(void)request_size;
	if (header == NULL || response == NULL || result_value == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	if (header->op == REGISTRY_OP_GET_INFO) {
		struct registry_get_info_response* info = response;

		if (response_capacity < sizeof(*info)) return SYSCALL_STATUS_FAILED;
		*info = (struct registry_get_info_response){
			.status = REGISTRY_STATUS_OK,
			.registry_pid = capability == 100u ? 1000u : 2000u,
		};
		*result_value = sizeof(*info);
		registry_info_calls++;
		return SYSCALL_STATUS_OK;
	}
	if (header->op == REGISTRY_OP_SET_CONTEXT_PROVIDER) {
		const struct registry_set_context_provider_request* set = request;
		if (request_size != sizeof(*set) || set->capability != 302u ||
				response_capacity < sizeof(struct registry_response))
			return SYSCALL_STATUS_BAD_ARGUMENT;
		*(struct registry_response*)response = (struct registry_response){.status = REGISTRY_STATUS_OK};
		*result_value = sizeof(struct registry_response);
		return SYSCALL_STATUS_OK;
	}
	if (header->op == REGISTRY_OP_ACQUIRE) {
		const struct registry_acquire_request* acquire = request;
		struct registry_acquire_response* acquired = response;
		if (request_size != sizeof(*acquire) || acquire->context_cap != 301u || response_capacity < sizeof(*acquired))
			return SYSCALL_STATUS_BAD_ARGUMENT;
		*acquired = (struct registry_acquire_response){.status = REGISTRY_STATUS_OK, .handle = {.capability = 400u}};
		*result_value = sizeof(*acquired);
		return SYSCALL_STATUS_OK;
	}
	if (header->op == REGISTRY_OP_WATCH) {
		const struct registry_watch_request* req = request;
		if (request_size != sizeof(*req) || req->context_cap != 301u || req->signal_capability != 300u)
			return SYSCALL_STATUS_BAD_ARGUMENT;
		struct registry_watch_response* watch = response;

		if (response_capacity < sizeof(*watch)) return SYSCALL_STATUS_FAILED;
		pthread_mutex_lock(&test_lock);
		if (block_registry_call) {
			registry_call_entered = true;
			pthread_cond_broadcast(&test_condition);
			while (!release_registry_call) pthread_cond_wait(&test_condition, &test_lock);
		}
		pthread_mutex_unlock(&test_lock);
		*watch = (struct registry_watch_response){
			.status = REGISTRY_STATUS_OK,
			.subscription_id = 1u,
			.counter = 0u,
		};
		*result_value = sizeof(*watch);
		return SYSCALL_STATUS_OK;
	}
	return SYSCALL_STATUS_BAD_ARGUMENT;
}

static void* write_standard_output(void* argument) {
	syscall_status_t* result = argument;

	*result = display_write("x", 1u);
	return NULL;
}

static void* replace_standard_streams(void* argument) {
	syscall_status_t* result = argument;

	*result = display_set_standard_streams(3u, 4u, 4u);
	return NULL;
}

static bool standard_stream_replacement_waits_for_users(void) {
	pthread_t writer;
	pthread_t replacer;
	syscall_status_t write_status = SYSCALL_STATUS_FAILED;
	syscall_status_t replace_status = SYSCALL_STATUS_FAILED;
	cap_id_t previous_input;
	cap_id_t previous_output;
	cap_id_t previous_error;

	if (display_set_standard_streams(1u, 2u, 2u) != SYSCALL_STATUS_OK) return false;
	if (pthread_create(&writer, NULL, write_standard_output, &write_status) != 0) return false;
	pthread_mutex_lock(&test_lock);
	while (!write_entered) pthread_cond_wait(&test_condition, &test_lock);
	pthread_mutex_unlock(&test_lock);
	if (pthread_create(&replacer, NULL, replace_standard_streams, &replace_status) != 0) return false;
	while (!display_test_replacing_standard_streams()) __asm__ volatile("" ::: "memory");
	if (drop_count(1u) != 0u || drop_count(2u) != 0u) return false;
	pthread_mutex_lock(&test_lock);
	release_write = true;
	pthread_cond_broadcast(&test_condition);
	pthread_mutex_unlock(&test_lock);
	if (pthread_join(writer, NULL) != 0 || pthread_join(replacer, NULL) != 0) return false;
	if (write_status != SYSCALL_STATUS_OK || replace_status != SYSCALL_STATUS_OK || drop_count(1u) != 1u ||
			drop_count(2u) != 1u)
		return false;
	if (display_exchange_standard_streams(5u, 6u, 6u, &previous_input, &previous_output, &previous_error) !=
			SYSCALL_STATUS_OK)
		return false;
	if (previous_input != 3u || previous_output != 4u || previous_error != 4u || drop_count(3u) != 0u ||
			drop_count(4u) != 0u)
		return false;
	return true;
}

static bool setters_drop_replaced_grants_once(void) {
	if (filesystem_set_working_directory(10u) != SYSCALL_STATUS_OK || filesystem_get_working_directory() != 10u)
		return false;
	if (filesystem_set_working_directory(11u) != SYSCALL_STATUS_OK || filesystem_get_working_directory() != 11u ||
			drop_count(10u) != 1u)
		return false;
	if (filesystem_set_working_directory(11u) != SYSCALL_STATUS_OK || drop_count(11u) != 0u) return false;
	if (context_set_capability(12u) != SYSCALL_STATUS_OK || context_get_capability() != 12u) return false;
	if (context_set_capability(13u) != SYSCALL_STATUS_OK || context_get_capability() != 13u || drop_count(12u) != 1u)
		return false;
	if (context_set_capability(13u) != SYSCALL_STATUS_OK || drop_count(13u) != 0u) return false;
	if (context_set_capability(CAP_ID_INVALID) != SYSCALL_STATUS_OK || context_get_capability() != CAP_ID_INVALID ||
			drop_count(13u) != 1u)
		return false;
	if (registry_set_publication_capability(14u) != SYSCALL_STATUS_OK || registry_get_publication_capability() != 14u)
		return false;
	if (registry_set_publication_capability(15u) != SYSCALL_STATUS_OK || registry_get_publication_capability() != 15u ||
			drop_count(14u) != 1u)
		return false;
	if (registry_set_publication_capability(15u) != SYSCALL_STATUS_OK || drop_count(15u) != 0u) return false;
	if (registry_set_publication_capability(CAP_ID_INVALID) != SYSCALL_STATUS_OK ||
			registry_get_publication_capability() != CAP_ID_INVALID || drop_count(15u) != 1u)
		return false;
	return true;
}

static bool registry_replacement_invalidates_pid_cache(void) {
	const struct registry_protocol_query query = {0};
	uint64_t subscription;
	uint64_t counter;

	if (context_set_capability(60u) != SYSCALL_STATUS_OK) return false;
	if (registry_set_capability(100u) != SYSCALL_STATUS_OK) return false;
	if (registry_watch(&query, 50u, &subscription, &counter).status != REGISTRY_STATUS_OK ||
			last_delegate_target != 1000u || registry_info_calls != 1u)
		return false;
	if (registry_watch(&query, 50u, &subscription, &counter).status != REGISTRY_STATUS_OK || registry_info_calls != 1u)
		return false;
	if (registry_set_capability(200u) != SYSCALL_STATUS_OK || registry_get_capability() != 200u ||
			drop_count(100u) != 1u)
		return false;
	if (registry_watch(&query, 50u, &subscription, &counter).status != REGISTRY_STATUS_OK ||
			last_delegate_target != 2000u || registry_info_calls != 2u)
		return false;
	return true;
}

struct registry_thread_result {
	syscall_status_t set_status;
	enum registry_status watch_status;
};

static void* watch_registry(void* argument) {
	struct registry_thread_result* result = argument;
	const struct registry_protocol_query query = {0};
	uint64_t subscription;
	uint64_t counter;

	result->watch_status = registry_watch(&query, 50u, &subscription, &counter).status;
	return NULL;
}

static void* replace_registry(void* argument) {
	struct registry_thread_result* result = argument;

	result->set_status = registry_set_capability(300u);
	return NULL;
}

static bool registry_replacement_waits_for_complete_operation(void) {
	struct registry_thread_result result = {
		.set_status = SYSCALL_STATUS_FAILED,
		.watch_status = REGISTRY_STATUS_TRANSPORT_ERROR,
	};
	pthread_t caller;
	pthread_t replacer;

	pthread_mutex_lock(&test_lock);
	block_registry_call = true;
	pthread_mutex_unlock(&test_lock);
	if (pthread_create(&caller, NULL, watch_registry, &result) != 0) return false;
	pthread_mutex_lock(&test_lock);
	while (!registry_call_entered) pthread_cond_wait(&test_condition, &test_lock);
	pthread_mutex_unlock(&test_lock);
	if (pthread_create(&replacer, NULL, replace_registry, &result) != 0) return false;
	while (!registry_test_replacing_capability()) __asm__ volatile("" ::: "memory");
	if (drop_count(200u) != 0u) return false;
	pthread_mutex_lock(&test_lock);
	release_registry_call = true;
	pthread_cond_broadcast(&test_condition);
	pthread_mutex_unlock(&test_lock);
	if (pthread_join(caller, NULL) != 0 || pthread_join(replacer, NULL) != 0) return false;
	return result.watch_status == REGISTRY_STATUS_OK && result.set_status == SYSCALL_STATUS_OK &&
	       registry_get_capability() == 300u && drop_count(200u) == 1u;
}

static bool registry_context_selection(void) {
	const struct registry_protocol_query query = {0};
	struct registry_service_handle handle;
	size_t previous = context_revoke_count;
	if (registry_set_context_provider(70u).status != REGISTRY_STATUS_OK) return false;
	if (registry_acquire(&query, "test", &handle).status != REGISTRY_STATUS_OK || last_context_source != 60u ||
			handle.capability != 400u || context_revoke_count != previous + 1u)
		return false;
	if (registry_acquire_in_context(61u, &query, "test", &handle).status != REGISTRY_STATUS_OK ||
			last_context_source != 61u || context_get_capability() != 60u || context_revoke_count != previous + 2u)
		return false;
	if (registry_acquire_in_context(62u, &query, "test", &handle).status != REGISTRY_STATUS_DENIED) return false;
	return registry_acquire_in_context(CAP_ID_INVALID, &query, "test", &handle).status == REGISTRY_STATUS_DENIED;
}

static bool configured_output_streams_retry_unavailability(void) {
	if (display_set_standard_streams(CAP_ID_INVALID, 71u, 72u) != SYSCALL_STATUS_OK) return false;
	display_retry_unavailable_output(71u, 72u);
	release_write = true;
	unavailable_writes = 2u;
	stream_write_calls = 0u;
	uint64_t before = display_unavailable_generation();
	if (display_write("x", 1u) != SYSCALL_STATUS_OK || stream_write_calls != 3u ||
			display_unavailable_generation() != before + 1u)
		return false;
	if (display_set_standard_streams(CAP_ID_INVALID, 73u, 73u) != SYSCALL_STATUS_OK) return false;
	unavailable_writes = 1u;
	if (display_write("x", 1u) != SYSCALL_STATUS_UNAVAILABLE || display_unavailable_generation() != before + 1u)
		return false;
	display_retry_unavailable_output(CAP_ID_INVALID, CAP_ID_INVALID);
	return true;
}

int main(void) {
	if (!standard_stream_replacement_waits_for_users()) return 1;
	if (!setters_drop_replaced_grants_once()) return 2;
	if (!registry_replacement_invalidates_pid_cache()) return 3;
	if (!registry_replacement_waits_for_complete_operation()) return 4;
	if (!registry_context_selection()) return 5;
	if (!configured_output_streams_retry_unavailability()) return 6;
	return 0;
}
