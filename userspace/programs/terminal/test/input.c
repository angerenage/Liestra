#define sched_yield host_sched_yield
#include <pthread.h>
#undef sched_yield
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <criterion/criterion.h>

#include "../src/input.c"

#define TEST_SIGNAL 17u
#define TEST_TEXT_CAP 23u

static struct terminal_input input;
static uint8_t terminal_storage;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static unsigned signal_count, signal_waiters, checkpoint_calls, dropped;
static bool hold_first_checkpoint;
static bool hold_poll_sleep, poll_sleep_entered;
static bool text_cap_valid;
static struct text_input_checkpoint_response checkpoints[4];
static syscall_status_t checkpoint_status;
static unsigned replies;
static syscall_status_t last_reply_status;
static size_t preedit_size;

syscall_status_t channel_reply(cap_call_id_t call_id, const void* data, size_t size, syscall_status_t status) {
	(void)call_id;
	(void)data;
	(void)size;
	replies++;
	last_reply_status = status;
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
	if (cap != TEST_SIGNAL) return SYSCALL_STATUS_BAD_ARGUMENT;
	pthread_mutex_lock(&mutex);
	signal_count++;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	return SYSCALL_STATUS_OK;
}

syscall_status_t signal_wait(cap_id_t cap, struct signal_message* message) {
	(void)message;
	if (cap != TEST_SIGNAL) return SYSCALL_STATUS_BAD_ARGUMENT;
	pthread_mutex_lock(&mutex);
	signal_waiters++;
	pthread_cond_broadcast(&changed);
	while (signal_count == 0u) pthread_cond_wait(&changed, &mutex);
	signal_count--;
	signal_waiters--;
	pthread_mutex_unlock(&mutex);
	return SYSCALL_STATUS_OK;
}

syscall_status_t signal_try_wait(cap_id_t cap, struct signal_message* message, bool* received) {
	(void)cap;
	(void)message;
	*received = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t sleep_ms(size_t milliseconds) {
	(void)milliseconds;
	pthread_mutex_lock(&mutex);
	poll_sleep_entered = true;
	pthread_cond_broadcast(&changed);
	while (hold_poll_sleep) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	return SYSCALL_STATUS_OK;
}

syscall_status_t text_input_checkpoint(cap_id_t cap, struct text_input_checkpoint_response* out) {
	if (cap != TEST_TEXT_CAP) return SYSCALL_STATUS_BAD_ARGUMENT;
	pthread_mutex_lock(&mutex);
	unsigned index = checkpoint_calls++;
	pthread_cond_broadcast(&changed);
	while (index == 0u && hold_first_checkpoint) pthread_cond_wait(&changed, &mutex);
	*out = checkpoints[index < 4u ? index : 3u];
	syscall_status_t status = checkpoint_status;
	pthread_mutex_unlock(&mutex);
	return status;
}

syscall_status_t cap_drop(cap_id_t cap) {
	if (cap != TEST_TEXT_CAP) return SYSCALL_STATUS_BAD_ARGUMENT;
	pthread_mutex_lock(&mutex);
	dropped++;
	pthread_mutex_unlock(&mutex);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t cap, bool* valid) {
	if (cap != TEST_TEXT_CAP) return SYSCALL_STATUS_BAD_ARGUMENT;
	*valid = text_cap_valid;
	return SYSCALL_STATUS_OK;
}

bool terminal_set_preedit(struct terminal* terminal, const uint8_t* text, size_t size, size_t selection) {
	(void)terminal;
	(void)text;
	(void)selection;
	preedit_size = size;
	return true;
}

bool terminal_scroll_to_bottom(struct terminal* terminal) {
	(void)terminal;
	return true;
}

static void reset(void) {
	memset(&input, 0, sizeof(input));
	input.terminal = (struct terminal*)&terminal_storage;
	input.space_signal_cap = TEST_SIGNAL;
	input.generation = 1u;
	input.preedit_enabled = true;
	signal_count = signal_waiters = checkpoint_calls = dropped = replies = 0u;
	hold_first_checkpoint = false;
	hold_poll_sleep = poll_sleep_entered = false;
	text_cap_valid = true;
	memset(checkpoints, 0, sizeof(checkpoints));
	checkpoint_status = SYSCALL_STATUS_OK;
	last_reply_status = SYSCALL_STATUS_OK;
	preedit_size = 0u;
}

static struct text_input_event text_event(
		enum text_input_event_type type, uint64_t frame, uint64_t composition, const char* text) {
	struct text_input_event event = {
		.sequence = frame,
		.frame = frame,
		.source_id = 1u,
		.composition_id = composition,
		.type = type,
		.flags = TEXT_INPUT_EVENT_FLAG_TEXT_END | TEXT_INPUT_EVENT_FLAG_FRAME_END,
	};
	if (text != NULL) {
		event.text_size = (uint32_t)strlen(text);
		event.text_total_size = event.text_size;
		memcpy(event.text, text, event.text_size);
	}
	return event;
}

static struct text_connection* connect_fake(void) {
	struct text_connection* connection = calloc(1u, sizeof(*connection));
	cr_assert_not_null(connection);
	connection->capability = TEST_TEXT_CAP;
	connection->references = 1u;
	input.text_connection = connection;
	return connection;
}

Test(terminal_input, flush_invalidates_fetched_frames_and_pending_reads, .init = reset) {
	input.bytes[0] = 'x';
	input.byte_count = 1u;
	input.pending[0] = (struct pending_read){.call_id = 1u, .size = 1u};
	input.pending_count = 1u;
	input.active_source = 1u;
	input.active_composition = 2u;
	preedit_size = 3u;
	struct text_input_event old = text_event(TEXT_INPUT_EVENT_COMMIT, 1u, 0u, "old");

	cr_assert(terminal_input_discard(&input));
	cr_assert_eq(input.generation, 2u);
	cr_assert_eq(input.byte_count, 0u);
	cr_assert_eq(input.bytes[0], 0u);
	cr_assert_eq(input.pending_count, 0u);
	cr_assert_eq(replies, 1u);
	cr_assert_eq(last_reply_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(preedit_size, 0u);
	cr_assert_eq(input.active_source, 0u);
	cr_assert(process_text_events(&input, &old, 1u, 1u, 0u));
	cr_assert_eq(input.byte_count, 0u);
	struct text_input_event fresh = text_event(TEXT_INPUT_EVENT_COMMIT, 2u, 0u, "new");
	cr_assert(process_text_events(&input, &fresh, 1u, input.generation, 0u));
	cr_assert_eq(input.byte_count, 3u);
	cr_assert_arr_eq(input.bytes, "new", 3u);
}

struct publish_argument {
	uint64_t generation;
	bool result;
};

static void* blocked_publish(void* opaque) {
	struct publish_argument* argument = opaque;
	argument->result = publish_bytes(&input, (const uint8_t*)"stale", 5u, argument->generation);
	return NULL;
}

Test(terminal_input, flush_wakes_and_invalidates_a_blocked_publisher, .init = reset) {
	input.byte_count = TERMINAL_INPUT_BUFFER_CAPACITY;
	struct publish_argument argument = {.generation = input.generation};
	pthread_t writer;
	cr_assert_eq(pthread_create(&writer, NULL, blocked_publish, &argument), 0);
	pthread_mutex_lock(&mutex);
	while (signal_waiters == 0u) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	cr_assert(terminal_input_discard(&input));
	cr_assert_eq(pthread_join(writer, NULL), 0);
	cr_assert(argument.result);
	cr_assert_eq(input.byte_count, 0u);
}

Test(terminal_input, checkpoint_drops_the_entire_frame_of_an_old_composition, .init = reset) {
	struct text_connection* connection = connect_fake();
	checkpoints[0] = (struct text_input_checkpoint_response){.sequence = 44u, .composition_id = 6u};
	cr_assert(terminal_input_discard(&input));
	cr_assert_eq(input.cutoff_sequence, 44u);
	cr_assert_eq(input.cutoff_composition_id, 6u);
	uint64_t generation = 1u, cursor = 17u, composition_cutoff = 0u;
	bool pending;
	cr_assert(refresh_text_connection(&input, connection, &generation, &cursor, &composition_cutoff, &pending));
	cr_assert_not(pending);
	cr_assert_eq(generation, 2u);
	cr_assert_eq(cursor, 44u);
	cr_assert_eq(composition_cutoff, 6u);

	struct text_input_event events[2] = {
		text_event(TEXT_INPUT_EVENT_KEY, 45u, 0u, "a"),
		text_event(TEXT_INPUT_EVENT_COMMIT, 45u, 6u, "old"),
	};
	events[0].flags = TEXT_INPUT_EVENT_FLAG_TEXT_END;
	events[0].key = TEXT_INPUT_KEY_TEXT;
	events[0].key_action = TEXT_INPUT_KEY_ACTION_PRESSED;
	events[0].key_modifiers = TEXT_INPUT_KEY_MODIFIER_LEFT_CONTROL;
	cr_assert(process_text_events(&input, events, 2u, input.generation, input.cutoff_composition_id));
	cr_assert_eq(input.byte_count, 0u);
	struct text_input_event old_preedit = text_event(TEXT_INPUT_EVENT_PREEDIT, 46u, 6u, "old");
	cr_assert(process_text_events(&input, &old_preedit, 1u, input.generation, input.cutoff_composition_id));
	cr_assert_eq(preedit_size, 0u);

	struct text_input_event fresh = text_event(TEXT_INPUT_EVENT_COMMIT, 47u, 7u, "ok");
	cr_assert(process_text_events(&input, &fresh, 1u, input.generation, input.cutoff_composition_id));
	cr_assert_eq(input.byte_count, 2u);
	cr_assert_arr_eq(input.bytes, "ok", 2u);
	input.text_connection = NULL;
	text_connection_release(&input, connection);
}

struct install_argument {
	struct text_connection* connection;
	uint64_t generation;
	uint64_t cursor;
	syscall_status_t status;
};

static void* install_connection(void* opaque) {
	struct install_argument* argument = opaque;
	argument->status = install_text_connection(&input, argument->connection, &argument->generation, &argument->cursor);
	return NULL;
}

Test(terminal_input, connection_rechecks_its_checkpoint_if_flush_races, .init = reset) {
	struct text_connection* connection = calloc(1u, sizeof(*connection));
	cr_assert_not_null(connection);
	connection->capability = TEST_TEXT_CAP;
	connection->references = 1u;
	checkpoints[0] = (struct text_input_checkpoint_response){.sequence = 5u, .composition_id = 2u};
	checkpoints[1] = (struct text_input_checkpoint_response){.sequence = 9u, .composition_id = 4u};
	hold_first_checkpoint = true;
	struct install_argument argument = {.connection = connection};
	pthread_t worker;
	cr_assert_eq(pthread_create(&worker, NULL, install_connection, &argument), 0);
	pthread_mutex_lock(&mutex);
	while (checkpoint_calls == 0u) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	cr_assert(terminal_input_discard(&input));
	pthread_mutex_lock(&mutex);
	hold_first_checkpoint = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	cr_assert_eq(pthread_join(worker, NULL), 0);
	cr_assert_eq(argument.status, SYSCALL_STATUS_OK);
	cr_assert_eq(checkpoint_calls, 2u);
	cr_assert_eq(argument.generation, 2u);
	cr_assert_eq(argument.cursor, 9u);
	cr_assert_eq(input.cutoff_composition_id, 4u);
	input.text_connection = NULL;
	text_connection_release(&input, connection);
}

static void* discard_input(void* opaque) {
	bool* result = opaque;
	*result = terminal_input_discard(&input);
	return NULL;
}

Test(terminal_input, publication_stays_closed_until_checkpoint_completes, .init = reset) {
	struct text_connection* connection = connect_fake();
	checkpoints[0] = (struct text_input_checkpoint_response){.sequence = 12u, .composition_id = 3u};
	hold_first_checkpoint = true;
	bool result = false;
	pthread_t worker;
	cr_assert_eq(pthread_create(&worker, NULL, discard_input, &result), 0);
	pthread_mutex_lock(&mutex);
	while (checkpoint_calls == 0u) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	cr_assert(input.cutoff_pending);
	struct stream_read_request read = {.header = {.op = STREAM_OP_READ}, .size = 1u};
	struct cap_request call = {.call_id = 1u, .request_size = sizeof(read), .response_capacity = 1u};
	cr_assert(terminal_input_read(&input, &call, (const uint8_t*)&read));
	cr_assert_eq(last_reply_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(input.pending_count, 0u);
	cr_assert(publish_bytes(&input, (const uint8_t*)"stale", 5u, input.generation));
	cr_assert_eq(input.byte_count, 0u);
	pthread_mutex_lock(&mutex);
	hold_first_checkpoint = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	cr_assert_eq(pthread_join(worker, NULL), 0);
	cr_assert(result);
	cr_assert_not(input.cutoff_pending);
	cr_assert(publish_bytes(&input, (const uint8_t*)"ok", 2u, input.generation));
	cr_assert_eq(input.byte_count, 2u);
	input.text_connection = NULL;
	text_connection_release(&input, connection);
}

Test(terminal_input, disconnect_keeps_a_checkpoint_capability_pinned, .init = reset) {
	struct text_connection* connection = connect_fake();
	hold_first_checkpoint = true;
	bool result = false;
	pthread_t worker;
	cr_assert_eq(pthread_create(&worker, NULL, discard_input, &result), 0);
	pthread_mutex_lock(&mutex);
	while (checkpoint_calls == 0u) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	input_lock(&input);
	input.text_connection = NULL;
	input_unlock(&input);
	text_connection_release(&input, connection);
	cr_assert_eq(dropped, 0u);
	pthread_mutex_lock(&mutex);
	hold_first_checkpoint = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	cr_assert_eq(pthread_join(worker, NULL), 0);
	cr_assert(result);
	cr_assert_eq(dropped, 1u);
	cr_assert_not(input.cutoff_pending);
}

Test(terminal_input, failed_checkpoint_retires_the_connection, .init = reset) {
	struct text_connection* connection = connect_fake();
	checkpoint_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert(terminal_input_discard(&input));
	cr_assert_null(input.text_connection);
	cr_assert_not(input.cutoff_pending);
	cr_assert_eq(connection->references, 1u);
	text_connection_release(&input, connection);
	cr_assert_eq(dropped, 1u);
}

static void* wait_for_silent_service(void* opaque) {
	struct text_connection* connection = opaque;
	syscall_status_t status = wait_for_text_signal(&input, connection, 99u, 1u);
	return (void*)(uintptr_t)(status == SYSCALL_STATUS_OK);
}

Test(terminal_input, silent_old_service_cannot_block_reconnection, .init = reset) {
	struct text_connection* connection = connect_fake();
	hold_poll_sleep = true;
	pthread_t worker;
	cr_assert_eq(pthread_create(&worker, NULL, wait_for_silent_service, connection), 0);
	pthread_mutex_lock(&mutex);
	while (!poll_sleep_entered) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	checkpoint_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert(terminal_input_discard(&input));
	pthread_mutex_lock(&mutex);
	hold_poll_sleep = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	void* result;
	cr_assert_eq(pthread_join(worker, &result), 0);
	cr_assert_neq((uintptr_t)result, 0u);
	cr_assert_null(input.text_connection);
	text_connection_release(&input, connection);
}

Test(terminal_input, revoked_service_is_detected_even_if_its_signal_stays_silent, .init = reset) {
	struct text_connection* connection = connect_fake();
	text_cap_valid = false;
	cr_assert_eq(wait_for_text_signal(&input, connection, 99u, input.generation), SYSCALL_STATUS_UNAVAILABLE);
	input.text_connection = NULL;
	text_connection_release(&input, connection);
}
