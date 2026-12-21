#define sched_yield host_sched_yield
#include <pthread.h>
#undef sched_yield
#include <stdlib.h>
#include <string.h>

#include <criterion/criterion.h>

#include "../src/text_input.c"
#define event_index text_server_event_index
#include "../src/server.c"
#undef event_index

#define TEST_KEYBOARD 9u
#define TEST_SIGNAL 10u

static struct text_input input;
static struct keyboard_event keyboard_events[2];
static uint64_t keyboard_snapshot;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static bool hold_translation, translation_entered, checkpoint_started;
static bool checkpoint_finished;
static bool hold_validation, validation_entered;
static bool hold_keyboard_checkpoint, keyboard_checkpoint_entered, spawn_async;
static pthread_t spawned_thread;
static _Thread_local void* spawned_allocation;
static _Alignas(uint64_t) uint8_t reply_data[CAP_MAX_RESPONSE_SIZE];
static size_t reply_size;
static syscall_status_t reply_status;

struct spawned_argument {
	uintptr_t entry;
	uint8_t data[];
};

static void* run_spawned(void* opaque) {
	struct spawned_argument* argument = opaque;
	spawned_allocation = argument;
	((void (*)(void*))argument->entry)(argument->data);
	free(argument);
	spawned_allocation = NULL;
	return NULL;
}

_Noreturn void thread_exit(uintptr_t code) {
	free(spawned_allocation);
	spawned_allocation = NULL;
	pthread_exit((void*)code);
}

syscall_status_t process_spawn_detached_thread(
		cap_id_t self, uintptr_t entry, const void* argument, size_t size, const char* name, size_t length) {
	(void)self;
	(void)name;
	(void)length;
	struct spawned_argument* copy = malloc(sizeof(*copy) + size);
	if (copy == NULL) return SYSCALL_STATUS_FAILED;
	copy->entry = entry;
	memcpy(copy->data, argument, size);
	if (pthread_create(&spawned_thread, NULL, run_spawned, copy) != 0) {
		free(copy);
		return SYSCALL_STATUS_FAILED;
	}
	if (!spawn_async && pthread_join(spawned_thread, NULL) != 0) return SYSCALL_STATUS_FAILED;
	return SYSCALL_STATUS_OK;
}

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	if (size > sizeof(reply_data)) return SYSCALL_STATUS_FAILED;
	reply_size = size;
	reply_status = status;
	if (size != 0u) memcpy(reply_data, data, size);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	(void)source;
	(void)target;
	(void)rights;
	(void)out;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	(void)cap;
	(void)rights;
	return SYSCALL_STATUS_OK;
}

syscall_status_t keyboard_checkpoint(cap_id_t cap, uint64_t* sequence) {
	if (cap != TEST_KEYBOARD) return SYSCALL_STATUS_UNAVAILABLE;
	pthread_mutex_lock(&mutex);
	keyboard_checkpoint_entered = true;
	pthread_cond_broadcast(&changed);
	while (hold_keyboard_checkpoint) pthread_cond_wait(&changed, &mutex);
	*sequence = keyboard_snapshot;
	pthread_mutex_unlock(&mutex);
	return SYSCALL_STATUS_OK;
}

syscall_status_t keyboard_read_events(cap_id_t cap, uint64_t after, struct keyboard_event* events, size_t capacity,
		struct keyboard_event_page* page) {
	if (cap != TEST_KEYBOARD) return SYSCALL_STATUS_UNAVAILABLE;
	size_t count = 0u;
	for (size_t i = 0u; i < 2u; i++)
		if (keyboard_events[i].sequence > after && count < capacity) events[count++] = keyboard_events[i];
	if (count == 0u) return SYSCALL_STATUS_UNAVAILABLE;
	*page = (struct keyboard_event_page){.oldest_sequence = 1u, .newest_sequence = 2u, .returned = count};
	return SYSCALL_STATUS_OK;
}

const char* text_layout_shortcut_map(
		const struct text_layout* layout, enum input_key_code key, uint32_t modifiers, uint32_t locks) {
	(void)layout;
	(void)key;
	(void)modifiers;
	(void)locks;
	return "a";
}

const char* text_layout_map(
		const struct text_layout* layout, enum input_key_code key, uint32_t modifiers, uint32_t locks) {
	(void)layout;
	(void)modifiers;
	(void)locks;
	return key == INPUT_KEY_A ? "^" : "b";
}

enum text_layout_result text_layout_apply(const struct text_layout* layout, const uint8_t* context, size_t context_size,
		const char* output, uint8_t* next_context, size_t* next_context_size, uint8_t** committed,
		size_t* committed_size) {
	(void)layout;
	(void)context;
	(void)context_size;
	pthread_mutex_lock(&mutex);
	translation_entered = true;
	pthread_cond_broadcast(&changed);
	while (hold_translation) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	if (output[0] == '^') {
		next_context[0] = '^';
		*next_context_size = 1u;
		*committed = NULL;
		*committed_size = 0u;
		return TEXT_LAYOUT_RESULT_PENDING;
	}
	*next_context_size = 0u;
	*committed = malloc(2u);
	if (*committed == NULL) return TEXT_LAYOUT_RESULT_NONE;
	memcpy(*committed, "ab", 2u);
	*committed_size = 2u;
	return TEXT_LAYOUT_RESULT_COMMIT;
}

utf8proc_ssize_t utf8proc_iterate(const utf8proc_uint8_t* text, utf8proc_ssize_t length, utf8proc_int32_t* codepoint) {
	pthread_mutex_lock(&mutex);
	if (hold_validation) {
		validation_entered = true;
		pthread_cond_broadcast(&changed);
		while (hold_validation) pthread_cond_wait(&changed, &mutex);
	}
	pthread_mutex_unlock(&mutex);
	if (length <= 0 || text[0] >= 0x80u) return -1;
	*codepoint = text[0];
	return 1;
}

void utf8proc_free(utf8proc_uint8_t* text) {
	free(text);
}

syscall_status_t signal_send(cap_id_t cap, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint32_t flags,
		struct signal_send_response* response) {
	(void)a;
	(void)b;
	(void)c;
	(void)d;
	(void)flags;
	(void)response;
	return cap == TEST_SIGNAL ? SYSCALL_STATUS_OK : SYSCALL_STATUS_BAD_ARGUMENT;
}

syscall_status_t monotonic_time_ns(uint64_t* out) {
	*out = 1u;
	return SYSCALL_STATUS_OK;
}

cap_id_t context_get_capability(void) {
	return CAP_ID_INVALID;
}

struct registry_call_result registry_advertise_in_context(
		cap_id_t context, const struct registry_service_selector* selector, cap_id_t capability, cap_rights_t rights) {
	(void)context;
	(void)selector;
	(void)capability;
	(void)rights;
	return (struct registry_call_result){.status = REGISTRY_STATUS_OK, .transport_status = SYSCALL_STATUS_OK};
}

struct registry_call_result registry_withdraw_in_scope(
		enum registry_scope scope, cap_id_t authority, const struct registry_service_selector* selector) {
	(void)scope;
	(void)authority;
	(void)selector;
	return (struct registry_call_result){.status = REGISTRY_STATUS_OK, .transport_status = SYSCALL_STATUS_OK};
}

static void reset(void) {
	memset(&input, 0, sizeof(input));
	input.keyboard_cap = TEST_KEYBOARD;
	input.event_signal_cap = TEST_SIGNAL;
	input.next_sequence = 1u;
	input.next_frame = 1u;
	input.next_source_id = 1u;
	input.next_composition_id = 1u;
	input.advertised = true;
	input.events = calloc(TEXT_INPUT_EVENT_QUEUE_CAPACITY, sizeof(*input.events));
	cr_assert_not_null(input.events);
	for (size_t i = 0u; i < 2u; i++) {
		keyboard_events[i] = (struct keyboard_event){
			.sequence = i + 1u,
			.frame = i + 1u,
			.timestamp_ns = i + 1u,
			.keyboard_id = 1u,
			.type = KEYBOARD_EVENT_KEY,
			.action = KEYBOARD_KEY_ACTION_PRESSED,
			.key = i == 0u ? INPUT_KEY_A : INPUT_KEY_B,
			.flags = KEYBOARD_EVENT_FLAG_FRAME_END,
		};
	}
	keyboard_snapshot = 1u;
	hold_translation = translation_entered = checkpoint_started = checkpoint_finished = false;
	hold_validation = validation_entered = false;
	hold_keyboard_checkpoint = keyboard_checkpoint_entered = spawn_async = false;
	reply_size = 0u;
	reply_status = SYSCALL_STATUS_FAILED;
}

Test(text_input_checkpoint, drains_only_the_captured_upstream_prefix_and_preserves_history, .init = reset) {
	struct text_input_checkpoint_response checkpoint;
	cr_assert_eq(text_input_get_checkpoint(&input, &checkpoint), SYSCALL_STATUS_OK);
	cr_assert_eq(input.keyboard_cursor, 1u);
	cr_assert_eq(checkpoint.sequence, 2u);
	cr_assert_eq(checkpoint.composition_id, 1u);
	cr_assert_eq(input.event_count, 2u);
	cr_assert_eq(input.events[1].type, TEXT_INPUT_EVENT_PREEDIT);
	struct text_input_event original[2] = {input.events[0], input.events[1]};

	keyboard_snapshot = 2u;
	cr_assert_eq(text_input_get_checkpoint(&input, &checkpoint), SYSCALL_STATUS_OK);
	cr_assert_eq(input.keyboard_cursor, 2u);
	cr_assert_eq(checkpoint.sequence, 5u);
	cr_assert_eq(checkpoint.composition_id, 1u);
	cr_assert_eq(input.event_count, 5u);
	cr_assert_arr_eq(input.events, original, sizeof(original));
	cr_assert_eq(input.events[4].type, TEXT_INPUT_EVENT_COMMIT);
	cr_assert_eq(input.events[4].composition_id, 1u);

	cr_assert_eq(text_input_get_checkpoint(&input, &checkpoint), SYSCALL_STATUS_OK);
	cr_assert_eq(checkpoint.sequence, 5u);
	cr_assert_eq(input.event_count, 5u);
	cr_assert_arr_eq(input.events, original, sizeof(original));
}

struct test_checkpoint_argument {
	struct text_input_checkpoint_response checkpoint;
	syscall_status_t status;
};

static void* publish_upstream(void* unused) {
	(void)unused;
	translation_lock(&input);
	bool success = handle_event(&input, &keyboard_events[0]);
	if (success) input.keyboard_cursor = 1u;
	translation_unlock(&input);
	return (void*)(uintptr_t)success;
}

static void* take_checkpoint(void* opaque) {
	struct test_checkpoint_argument* argument = opaque;
	pthread_mutex_lock(&mutex);
	checkpoint_started = true;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	argument->status = text_input_get_checkpoint(&input, &argument->checkpoint);
	pthread_mutex_lock(&mutex);
	checkpoint_finished = true;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	return NULL;
}

Test(text_input_checkpoint, waits_for_in_flight_translation_before_cutoff, .init = reset) {
	hold_translation = true;
	pthread_t publisher, checker;
	cr_assert_eq(pthread_create(&publisher, NULL, publish_upstream, NULL), 0);
	pthread_mutex_lock(&mutex);
	while (!translation_entered) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	struct test_checkpoint_argument argument = {0};
	cr_assert_eq(pthread_create(&checker, NULL, take_checkpoint, &argument), 0);
	pthread_mutex_lock(&mutex);
	while (!checkpoint_started) pthread_cond_wait(&changed, &mutex);
	cr_assert_not(checkpoint_finished);
	hold_translation = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	void* published;
	cr_assert_eq(pthread_join(publisher, &published), 0);
	cr_assert_neq((uintptr_t)published, 0u);
	cr_assert_eq(pthread_join(checker, NULL), 0);
	cr_assert_eq(argument.status, SYSCALL_STATUS_OK);
	cr_assert_eq(argument.checkpoint.sequence, 2u);
	cr_assert_eq(argument.checkpoint.composition_id, 1u);
	cr_assert_eq(input.event_count, 2u);
}

static void* publish_directly(void* unused) {
	(void)unused;
	const struct text_input_action action = {
		.type = TEXT_INPUT_EVENT_COMMIT,
		.source_id = 1u,
		.text = (const uint8_t*)"x",
		.text_size = 1u,
	};
	return (void*)(uintptr_t)text_input_publish_actions(&input, &action, 1u);
}

Test(text_input_checkpoint, includes_a_concurrent_publication_already_in_progress, .init = reset) {
	input.keyboard_cap = CAP_ID_INVALID;
	hold_validation = true;
	pthread_t publisher, checker;
	cr_assert_eq(pthread_create(&publisher, NULL, publish_directly, NULL), 0);
	pthread_mutex_lock(&mutex);
	while (!validation_entered) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	struct test_checkpoint_argument argument = {0};
	cr_assert_eq(pthread_create(&checker, NULL, take_checkpoint, &argument), 0);
	pthread_mutex_lock(&mutex);
	while (!checkpoint_started) pthread_cond_wait(&changed, &mutex);
	cr_assert_not(checkpoint_finished);
	hold_validation = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	void* published;
	cr_assert_eq(pthread_join(publisher, &published), 0);
	cr_assert_neq((uintptr_t)published, 0u);
	cr_assert_eq(pthread_join(checker, NULL), 0);
	cr_assert_eq(argument.status, SYSCALL_STATUS_OK);
	cr_assert_eq(argument.checkpoint.sequence, 1u);
	cr_assert_eq(input.event_count, 1u);
}

Test(text_input_checkpoint, protocol_checkpoint_keeps_events_readable_to_other_clients, .init = reset) {
	input.keyboard_cap = CAP_ID_INVALID;
	const struct text_input_action action = {
		.type = TEXT_INPUT_EVENT_COMMIT,
		.source_id = 1u,
		.text = (const uint8_t*)"x",
		.text_size = 1u,
	};
	cr_assert(text_input_publish_actions(&input, &action, 1u));
	const struct text_input_checkpoint_request checkpoint_request = {.header = {.op = TEXT_INPUT_OP_CHECKPOINT}};
	struct cap_request call = {
		.object_id = TEXT_INPUT_OBJECT_ID,
		.rights = CAP_CALL | CAP_READ,
		.request_size = sizeof(checkpoint_request),
		.response_capacity = sizeof(struct text_input_checkpoint_response),
	};
	uint64_t response_storage[CAP_MAX_RESPONSE_SIZE / sizeof(uint64_t)];
	cr_assert(dispatch(&input, &call, &checkpoint_request, response_storage));
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, sizeof(struct text_input_checkpoint_response));
	struct text_input_checkpoint_response checkpoint;
	memcpy(&checkpoint, reply_data, sizeof(checkpoint));
	cr_assert_eq(checkpoint.sequence, 1u);
	cr_assert_eq(input.event_count, 1u);

	const struct text_input_read_events_request read_request = {
		.header = {.op = TEXT_INPUT_OP_READ_EVENTS},
		.after_sequence = 0u,
		.count = 1u,
	};
	call.request_size = sizeof(read_request);
	call.response_capacity = sizeof(response_storage);
	cr_assert(dispatch(&input, &call, &read_request, response_storage));
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, sizeof(struct text_input_read_events_response) + sizeof(struct text_input_event));
	struct text_input_read_events_response* response = (void*)reply_data;
	cr_assert_eq(response->returned, 1u);
	cr_assert_eq(response->events[0].sequence, 1u);
	cr_assert_eq(response->events[0].text[0], 'x');
	cr_assert_eq(input.event_count, 1u);
}

Test(text_input_checkpoint, server_remains_available_during_an_upstream_checkpoint, .init = reset) {
	input.keyboard_cap = CAP_ID_INVALID;
	const struct text_input_action action = {
		.type = TEXT_INPUT_EVENT_COMMIT,
		.source_id = 1u,
		.text = (const uint8_t*)"x",
		.text_size = 1u,
	};
	cr_assert(text_input_publish_actions(&input, &action, 1u));
	input.keyboard_cap = TEST_KEYBOARD;
	keyboard_snapshot = 0u;
	hold_keyboard_checkpoint = true;
	spawn_async = true;
	const struct text_input_checkpoint_request checkpoint_request = {.header = {.op = TEXT_INPUT_OP_CHECKPOINT}};
	struct cap_request call = {
		.object_id = TEXT_INPUT_OBJECT_ID,
		.rights = CAP_CALL | CAP_READ,
		.request_size = sizeof(checkpoint_request),
		.response_capacity = sizeof(struct text_input_checkpoint_response),
	};
	uint64_t response_storage[CAP_MAX_RESPONSE_SIZE / sizeof(uint64_t)];
	cr_assert(dispatch(&input, &call, &checkpoint_request, response_storage));
	pthread_mutex_lock(&mutex);
	while (!keyboard_checkpoint_entered) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);

	/* Reentrant checkpoints fail promptly, while ordinary readers still work. */
	cr_assert(dispatch(&input, &call, &checkpoint_request, response_storage));
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	const struct text_input_read_events_request read_request = {
		.header = {.op = TEXT_INPUT_OP_READ_EVENTS},
		.after_sequence = 0u,
		.count = 1u,
	};
	call.request_size = sizeof(read_request);
	call.response_capacity = sizeof(response_storage);
	cr_assert(dispatch(&input, &call, &read_request, response_storage));
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	struct text_input_read_events_response* response = (void*)reply_data;
	cr_assert_eq(response->events[0].text[0], 'x');

	pthread_mutex_lock(&mutex);
	hold_keyboard_checkpoint = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	cr_assert_eq(pthread_join(spawned_thread, NULL), 0);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_not(input.checkpoint_busy);
}
