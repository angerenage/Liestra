#define sched_yield host_sched_yield
#include <pthread.h>
#undef sched_yield
#include <stdlib.h>
#include <string.h>

#include <criterion/criterion.h>

#include "../src/keyboard_controller.c"

#define TEST_MANAGER 11u
#define TEST_EVENT_SIGNAL 12u
#define TEST_ACTIVITY_SIGNAL 13u
#define TEST_REPEAT_SIGNAL 14u

static struct keyboard_controller controller;
static struct input_manager_event manager_events[2];
static uint64_t manager_snapshot;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static bool hold_read, read_entered, checkpoint_started, checkpoint_finished;

syscall_status_t input_manager_checkpoint(cap_id_t cap, uint64_t* sequence) {
	if (cap != TEST_MANAGER) return SYSCALL_STATUS_UNAVAILABLE;
	*sequence = manager_snapshot;
	return SYSCALL_STATUS_OK;
}

syscall_status_t input_manager_get_info(cap_id_t cap, struct input_manager_get_info_response* info) {
	if (cap != TEST_MANAGER) return SYSCALL_STATUS_UNAVAILABLE;
	memset(info, 0, sizeof(*info));
	info->newest_sequence = manager_snapshot;
	return SYSCALL_STATUS_OK;
}

syscall_status_t input_manager_read_events(cap_id_t cap, uint64_t after, struct input_manager_event* events,
		size_t capacity, struct input_manager_event_page* page) {
	if (cap != TEST_MANAGER) return SYSCALL_STATUS_UNAVAILABLE;
	pthread_mutex_lock(&mutex);
	read_entered = true;
	pthread_cond_broadcast(&changed);
	while (hold_read) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	size_t count = 0u;
	for (size_t i = 0u; i < 2u; i++)
		if (manager_events[i].sequence > after && count < capacity) events[count++] = manager_events[i];
	if (count == 0u) return SYSCALL_STATUS_UNAVAILABLE;
	*page = (struct input_manager_event_page){.oldest_sequence = 1u, .newest_sequence = 2u, .returned = count};
	return SYSCALL_STATUS_OK;
}

syscall_status_t input_manager_enumerate_sources(cap_id_t cap, uint64_t generation, uint64_t offset,
		struct input_manager_source* sources, size_t capacity, size_t* returned, uint64_t* total) {
	(void)cap;
	(void)generation;
	(void)offset;
	(void)sources;
	(void)capacity;
	(void)returned;
	(void)total;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t input_manager_read_descriptors(cap_id_t cap, uint64_t generation, uint64_t source, uint64_t offset,
		struct input_control_descriptor* descriptors, size_t capacity, size_t* returned, uint64_t* total) {
	(void)cap;
	(void)generation;
	(void)source;
	(void)offset;
	(void)descriptors;
	(void)capacity;
	(void)returned;
	(void)total;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t input_manager_read_output_descriptors(cap_id_t cap, uint64_t generation, uint64_t source,
		uint64_t offset, struct input_output_descriptor* descriptors, size_t capacity, size_t* returned,
		uint64_t* total) {
	(void)cap;
	(void)generation;
	(void)source;
	(void)offset;
	(void)descriptors;
	(void)capacity;
	(void)returned;
	(void)total;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t signal_send(cap_id_t cap, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint32_t flags,
		struct signal_send_response* response) {
	(void)a;
	(void)b;
	(void)c;
	(void)d;
	(void)flags;
	(void)response;
	return cap == TEST_EVENT_SIGNAL || cap == TEST_ACTIVITY_SIGNAL || cap == TEST_REPEAT_SIGNAL
				   ? SYSCALL_STATUS_OK
				   : SYSCALL_STATUS_BAD_ARGUMENT;
}

syscall_status_t monotonic_time_ns(uint64_t* out) {
	*out = 1u;
	return SYSCALL_STATUS_OK;
}

static void reset(void) {
	memset(&controller, 0, sizeof(controller));
	controller.manager_cap = TEST_MANAGER;
	controller.event_signal_cap = TEST_EVENT_SIGNAL;
	controller.activity_cap = TEST_ACTIVITY_SIGNAL;
	controller.repeat_activity_cap = TEST_REPEAT_SIGNAL;
	controller.next_sequence = 1u;
	controller.next_frame = 1u;
	controller.next_press_order = 1u;
	controller.events = calloc(KEYBOARD_CONTROLLER_EVENT_QUEUE_CAPACITY, sizeof(*controller.events));
	controller.keyboards = calloc(1u, sizeof(*controller.keyboards));
	cr_assert_not_null(controller.events);
	cr_assert_not_null(controller.keyboards);
	controller.keyboards->id = 1u;
	controller.keyboards->source_id = 1u;
	controller.keyboard_count = 1u;
	for (size_t i = 0u; i < 2u; i++) {
		manager_events[i] = (struct input_manager_event){
			.sequence = i + 1u,
			.frame = i + 1u,
			.timestamp_ns = i + 1u,
			.source_id = 1u,
			.type = INPUT_MANAGER_EVENT_CONTROL,
			.device_class = INPUT_DEVICE_CLASS_KEYBOARD,
			.control_kind = INPUT_CONTROL_KIND_KEY,
			.control_code = i == 0u ? INPUT_KEY_A : INPUT_KEY_B,
			.value = 1,
			.flags = INPUT_MANAGER_EVENT_FLAG_FRAME_END,
		};
	}
	manager_snapshot = 1u;
	hold_read = read_entered = checkpoint_started = checkpoint_finished = false;
}

Test(keyboard_checkpoint, drains_only_the_captured_manager_prefix_and_preserves_history, .init = reset) {
	uint64_t sequence;
	cr_assert_eq(keyboard_controller_checkpoint(&controller, &sequence), SYSCALL_STATUS_OK);
	cr_assert_eq(controller.manager_cursor, 1u);
	cr_assert_eq(sequence, 1u);
	cr_assert_eq(controller.event_count, 1u);
	cr_assert_eq(controller.events[0].key, INPUT_KEY_A);
	struct keyboard_event original = controller.events[0];

	manager_snapshot = 2u;
	cr_assert_eq(keyboard_controller_checkpoint(&controller, &sequence), SYSCALL_STATUS_OK);
	cr_assert_eq(controller.manager_cursor, 2u);
	cr_assert_eq(sequence, 2u);
	cr_assert_eq(controller.event_count, 2u);
	cr_assert_arr_eq(&controller.events[0], &original, sizeof(original));
	cr_assert_eq(controller.events[1].key, INPUT_KEY_B);
	cr_assert_eq(keyboard_controller_checkpoint(&controller, &sequence), SYSCALL_STATUS_OK);
	cr_assert_eq(controller.event_count, 2u);
}

struct checkpoint_argument {
	uint64_t sequence;
	syscall_status_t status;
};

static void* drain_input(void* unused) {
	(void)unused;
	manager_lock(&controller);
	bool success = drain_manager(&controller, false, 0u);
	manager_unlock(&controller);
	return (void*)(uintptr_t)success;
}

static void* take_checkpoint(void* opaque) {
	struct checkpoint_argument* argument = opaque;
	pthread_mutex_lock(&mutex);
	checkpoint_started = true;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	argument->status = keyboard_controller_checkpoint(&controller, &argument->sequence);
	pthread_mutex_lock(&mutex);
	checkpoint_finished = true;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	return NULL;
}

Test(keyboard_checkpoint, waits_for_in_flight_manager_processing, .init = reset) {
	hold_read = true;
	pthread_t producer, checker;
	cr_assert_eq(pthread_create(&producer, NULL, drain_input, NULL), 0);
	pthread_mutex_lock(&mutex);
	while (!read_entered) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	manager_snapshot = 2u;
	struct checkpoint_argument argument = {0};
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
	cr_assert_eq(argument.sequence, 2u);
	cr_assert_eq(controller.event_count, 2u);
}

Test(keyboard_checkpoint, fails_closed_when_manager_is_disconnected, .init = reset) {
	controller.manager_cap = CAP_ID_INVALID;
	uint64_t sequence = 99u;
	cr_assert_eq(keyboard_controller_checkpoint(&controller, &sequence), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(sequence, 99u);
}
