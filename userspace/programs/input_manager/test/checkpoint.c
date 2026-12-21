#define sched_yield host_sched_yield
#include <pthread.h>
#undef sched_yield
#include <stdlib.h>
#include <string.h>

#include <criterion/criterion.h>

#include "../src/input_manager.c"
#define event_index manager_server_event_index
#define wake_manager manager_server_wake_manager
#include "../src/server.c"
#undef wake_manager
#undef event_index

#define TEST_SOURCE 31u
#define TEST_EVENT_SIGNAL 32u
#define TEST_ACTIVITY_SIGNAL 33u

static struct input_manager manager;
static struct managed_input_source source;
static struct input_control_descriptor descriptor;
static struct input_event source_events[3];
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static bool hold_read, read_entered, checkpoint_started, checkpoint_finished;
static bool source_valid;

static syscall_status_t reply_status;

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	(void)data;
	(void)size;
	reply_status = status;
	return SYSCALL_STATUS_OK;
}

syscall_status_t input_set_outputs(cap_id_t cap, const struct input_output_value* values, size_t count) {
	(void)cap;
	(void)values;
	(void)count;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t process_spawn_detached_thread(
		cap_id_t self, uintptr_t entry, const void* argument, size_t size, const char* name, size_t length) {
	(void)self;
	(void)entry;
	(void)argument;
	(void)size;
	(void)name;
	(void)length;
	return SYSCALL_STATUS_FAILED;
}

_Noreturn void thread_exit(uintptr_t code) {
	(void)code;
	abort();
}

syscall_status_t cap_valid(cap_id_t cap, bool* valid) {
	if (cap != TEST_SOURCE) return SYSCALL_STATUS_BAD_ARGUMENT;
	*valid = source_valid;
	return SYSCALL_STATUS_OK;
}

syscall_status_t input_read_events(
		cap_id_t cap, uint64_t after, struct input_event* events, size_t capacity, struct input_event_page* page) {
	if (cap != TEST_SOURCE) return SYSCALL_STATUS_UNAVAILABLE;
	pthread_mutex_lock(&mutex);
	read_entered = true;
	pthread_cond_broadcast(&changed);
	while (hold_read) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	if (after >= 3u) return SYSCALL_STATUS_UNAVAILABLE;
	size_t count = after == 0u ? 1u : (size_t)(3u - after);
	if (count > capacity) count = capacity;
	memcpy(events, &source_events[after], count * sizeof(*events));
	*page = (struct input_event_page){
		.oldest_sequence = 1u,
		.newest_sequence = after == 0u ? 2u : 3u,
		.returned = count,
	};
	return SYSCALL_STATUS_OK;
}

syscall_status_t signal_send(cap_id_t cap, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint32_t flags,
		struct signal_send_response* response) {
	(void)a;
	(void)b;
	(void)c;
	(void)d;
	(void)flags;
	(void)response;
	return cap == TEST_EVENT_SIGNAL || cap == TEST_ACTIVITY_SIGNAL ? SYSCALL_STATUS_OK : SYSCALL_STATUS_BAD_ARGUMENT;
}

syscall_status_t monotonic_time_ns(uint64_t* out) {
	*out = 1u;
	return SYSCALL_STATUS_OK;
}

static void reset(void) {
	memset(&manager, 0, sizeof(manager));
	memset(&source, 0, sizeof(source));
	descriptor = (struct input_control_descriptor){
		.id = 1u,
		.kind = INPUT_CONTROL_KIND_KEY,
		.code = INPUT_KEY_A,
		.logical_minimum = 0,
		.logical_maximum = 1,
	};
	manager.events = calloc(INPUT_MANAGER_EVENT_QUEUE_CAPACITY, sizeof(*manager.events));
	cr_assert_not_null(manager.events);
	manager.next_sequence = 1u;
	manager.next_frame = 1u;
	manager.topology_generation = 1u;
	manager.event_signal_cap = TEST_EVENT_SIGNAL;
	manager.activity_cap = TEST_ACTIVITY_SIGNAL;
	manager.sources = &source;
	manager.source_count = 1u;
	source.active = true;
	source.id = 1u;
	source.device_class = INPUT_DEVICE_CLASS_KEYBOARD;
	source.input_cap = TEST_SOURCE;
	source.descriptors = &descriptor;
	source.descriptor_count = 1u;
	for (size_t i = 0u; i < 3u; i++) {
		source_events[i] = (struct input_event){
			.sequence = i + 1u,
			.frame = i + 1u,
			.timestamp_ns = i + 1u,
			.type = INPUT_EVENT_TYPE_CONTROL,
			.control_id = 1u,
			.value = (int64_t)(i % 2u),
			.flags = INPUT_EVENT_FLAG_FRAME_END,
		};
	}
	hold_read = read_entered = checkpoint_started = checkpoint_finished = false;
	source_valid = true;
}

Test(input_manager_checkpoint, drains_a_fixed_source_prefix_without_consuming_history, .init = reset) {
	struct input_event original[3];
	memcpy(original, source_events, sizeof(original));
	uint64_t sequence;
	cr_assert_eq(input_manager_get_checkpoint(&manager, &sequence), SYSCALL_STATUS_OK);
	cr_assert_eq(source.cursor, 2u);
	cr_assert_eq(sequence, 2u);
	cr_assert_eq(manager.event_count, 2u);
	cr_assert_eq(manager.events[0].sequence, 1u);
	cr_assert_eq(manager.events[1].sequence, 2u);
	cr_assert_arr_eq(source_events, original, sizeof(original));
	struct input_manager_event first = manager.events[0];

	cr_assert_eq(input_manager_get_checkpoint(&manager, &sequence), SYSCALL_STATUS_OK);
	cr_assert_eq(source.cursor, 3u);
	cr_assert_eq(sequence, 3u);
	cr_assert_eq(manager.event_count, 3u);
	cr_assert_arr_eq(&manager.events[0], &first, sizeof(first));
	cr_assert_arr_eq(source_events, original, sizeof(original));
}

struct test_checkpoint_argument {
	uint64_t sequence;
	syscall_status_t status;
};

static void* drain_input(void* unused) {
	(void)unused;
	processing_lock(&manager);
	enum drain_result result = drain_source(&manager, &source, false);
	processing_unlock(&manager);
	return (void*)(uintptr_t)(result == DRAIN_RESULT_OK);
}

static void* take_checkpoint(void* opaque) {
	struct test_checkpoint_argument* argument = opaque;
	pthread_mutex_lock(&mutex);
	checkpoint_started = true;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	argument->status = input_manager_get_checkpoint(&manager, &argument->sequence);
	pthread_mutex_lock(&mutex);
	checkpoint_finished = true;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	return NULL;
}

Test(input_manager_checkpoint, waits_for_in_flight_source_processing, .init = reset) {
	hold_read = true;
	pthread_t producer, checker;
	cr_assert_eq(pthread_create(&producer, NULL, drain_input, NULL), 0);
	pthread_mutex_lock(&mutex);
	while (!read_entered) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	struct test_checkpoint_argument argument = {0};
	cr_assert_eq(pthread_create(&checker, NULL, take_checkpoint, &argument), 0);
	pthread_mutex_lock(&mutex);
	while (!checkpoint_started) pthread_cond_wait(&changed, &mutex);
	cr_assert_not(checkpoint_finished);
	hold_read = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	void* processed;
	cr_assert_eq(pthread_join(producer, &processed), 0);
	cr_assert_neq((uintptr_t)processed, 0u);
	cr_assert_eq(pthread_join(checker, NULL), 0);
	cr_assert_eq(argument.status, SYSCALL_STATUS_OK);
	cr_assert_eq(argument.sequence, 3u);
	cr_assert_eq(manager.event_count, 3u);
}

Test(input_manager_checkpoint, fails_closed_for_a_lost_source, .init = reset) {
	source_valid = false;
	uint64_t sequence = 99u;
	cr_assert_eq(input_manager_get_checkpoint(&manager, &sequence), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(sequence, 99u);
	cr_assert_eq(manager.event_count, 0u);
}

Test(input_manager_checkpoint, provider_callbacks_do_not_wait_on_its_own_read, .init = reset) {
	hold_read = true;
	pthread_t producer;
	cr_assert_eq(pthread_create(&producer, NULL, drain_input, NULL), 0);
	pthread_mutex_lock(&mutex);
	while (!read_entered) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);

	struct cap_request call = {
		.request_size = sizeof(struct input_manager_checkpoint_request),
		.response_capacity = sizeof(struct input_manager_checkpoint_response),
	};
	cr_assert(dispatch_checkpoint(&manager, &call));
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	call.request_size = sizeof(struct input_manager_get_info_request);
	call.response_capacity = sizeof(struct input_manager_get_info_response);
	cr_assert(dispatch_get_info(&manager, &call));
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);

	uint64_t storage[(sizeof(struct input_manager_set_outputs_request) + sizeof(struct input_output_value) + 7u) / 8u];
	memset(storage, 0, sizeof(storage));
	struct input_manager_set_outputs_request* request = (void*)storage;
	request->header.op = INPUT_MANAGER_OP_SET_OUTPUTS;
	request->topology_generation = 1u;
	request->source_id = source.id;
	request->count = 1u;
	call.request_size = sizeof(*request) + sizeof(struct input_output_value);
	cr_assert(dispatch_set_outputs(&manager, &call, request));
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);

	pthread_mutex_lock(&mutex);
	hold_read = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	void* processed;
	cr_assert_eq(pthread_join(producer, &processed), 0);
	cr_assert_neq((uintptr_t)processed, 0u);
}
