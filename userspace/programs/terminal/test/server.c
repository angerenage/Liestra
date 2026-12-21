#define sched_yield host_sched_yield
#include <pthread.h>
#undef sched_yield
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <criterion/criterion.h>

#include "../src/server.c"

#define TEST_SELF 41u
#define TEST_THREAD 42u

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static pthread_t worker;
static bool hold_discard, discard_entered;
static syscall_status_t replies[4];
static size_t reply_sizes[4];
static _Thread_local void* allocation;

struct spawned_argument {
	uintptr_t entry;
	uint8_t data[];
};

static void* run_spawned(void* opaque) {
	struct spawned_argument* argument = opaque;
	allocation = argument;
	((void (*)(void*))argument->entry)(argument->data);
	free(argument);
	return NULL;
}

syscall_status_t process_spawn_thread(
		cap_id_t self, uintptr_t entry, const void* data, size_t size, const char* name, size_t length, cap_id_t* out) {
	(void)name;
	(void)length;
	if (self != TEST_SELF) return SYSCALL_STATUS_BAD_ARGUMENT;
	struct spawned_argument* copy = malloc(sizeof(*copy) + size);
	if (copy == NULL) return SYSCALL_STATUS_FAILED;
	copy->entry = entry;
	memcpy(copy->data, data, size);
	if (pthread_create(&worker, NULL, run_spawned, copy) != 0) {
		free(copy);
		return SYSCALL_STATUS_FAILED;
	}
	*out = TEST_THREAD;
	return SYSCALL_STATUS_OK;
}

_Noreturn void thread_exit(uintptr_t code) {
	free(allocation);
	allocation = NULL;
	pthread_exit((void*)code);
}

syscall_status_t thread_join(cap_id_t cap, uintptr_t* code) {
	(void)code;
	return cap == TEST_THREAD && pthread_join(worker, NULL) == 0 ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED;
}

syscall_status_t cap_drop(cap_id_t cap) {
	(void)cap;
	return SYSCALL_STATUS_OK;
}

syscall_status_t channel_reply(cap_call_id_t id, const void* data, size_t size, syscall_status_t status) {
	(void)data;
	if (id >= 4u) return SYSCALL_STATUS_BAD_ARGUMENT;
	pthread_mutex_lock(&mutex);
	replies[id] = status;
	reply_sizes[id] = size;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	return SYSCALL_STATUS_OK;
}

bool terminal_input_discard(struct terminal_input* input) {
	(void)input;
	pthread_mutex_lock(&mutex);
	discard_entered = true;
	pthread_cond_broadcast(&changed);
	while (hold_discard) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);
	return true;
}

bool terminal_input_read(struct terminal_input* input, const struct cap_request* call, const uint8_t* data) {
	(void)input;
	(void)call;
	(void)data;
	return false;
}

bool terminal_input_set_preedit_enabled(struct terminal_input* input, bool enabled) {
	(void)input;
	(void)enabled;
	return true;
}

bool terminal_get_dimensions(const struct terminal* terminal, size_t* columns, size_t* rows) {
	(void)terminal;
	*columns = 80u;
	*rows = 25u;
	return true;
}

bool terminal_get_cursor_position(struct terminal* terminal, size_t* column, size_t* row, uint64_t* line) {
	(void)terminal;
	(void)column;
	(void)row;
	(void)line;
	return false;
}

bool terminal_selection_get(struct terminal* terminal, struct terminal_get_selection_response* selection) {
	(void)terminal;
	(void)selection;
	return false;
}

bool terminal_selection_set(
		struct terminal* terminal, struct terminal_selection_position a, struct terminal_selection_position b) {
	(void)terminal;
	(void)a;
	(void)b;
	return false;
}

bool terminal_selection_clear(struct terminal* terminal) {
	(void)terminal;
	return true;
}

enum terminal_clipboard_copy_result terminal_clipboard_copy_selection(struct terminal* terminal) {
	(void)terminal;
	return TERMINAL_CLIPBOARD_COPY_UNAVAILABLE;
}

bool terminal_clipboard_get(struct terminal* terminal, void* data, size_t capacity, size_t* size) {
	(void)terminal;
	(void)data;
	(void)capacity;
	(void)size;
	return false;
}

bool terminal_clipboard_text_valid(const void* text, size_t size) {
	(void)text;
	(void)size;
	return true;
}

bool terminal_clipboard_set(struct terminal* terminal, const void* text, size_t size) {
	(void)terminal;
	(void)text;
	(void)size;
	return true;
}

bool terminal_write(struct terminal* terminal, const uint8_t* data, size_t size, size_t* written) {
	(void)terminal;
	(void)data;
	*written = size;
	return true;
}

struct trace_scope trace_scope_open(struct trace_label* label) {
	return (struct trace_scope){.label = label, .active = false};
}

void trace_scope_close(struct trace_scope* scope) {
	(void)scope;
}

Test(terminal_server, a_checkpoint_does_not_block_callbacks_or_a_second_discard, .timeout = 3) {
	struct terminal_server server = {.self_cap = TEST_SELF, .discard_thread_cap = CAP_ID_INVALID};
	struct terminal* terminal = (struct terminal*)&server;
	struct terminal_input* input = (struct terminal_input*)&server;
	struct terminal_discard_input_request discard = {.header = {.op = TERMINAL_OP_DISCARD_INPUT}};
	struct cap_request call = {
		.call_id = 1u,
		.object_id = TERMINAL_SERVICE_OBJECT_ID,
		.rights = CAP_CALL | CAP_MANAGE,
		.request_size = sizeof(discard),
		.response_capacity = 0u
	};
	memset(replies, 0xff, sizeof(replies));
	memset(reply_sizes, 0, sizeof(reply_sizes));
	hold_discard = true;
	discard_entered = false;
	cr_assert(dispatch_request(&server, terminal, input, &call, (const uint8_t*)&discard));
	pthread_mutex_lock(&mutex);
	while (!discard_entered) pthread_cond_wait(&changed, &mutex);
	pthread_mutex_unlock(&mutex);

	struct terminal_get_info_request info = {.header = {.op = TERMINAL_OP_GET_INFO}};
	call.call_id = 2u;
	call.rights = CAP_CALL | CAP_READ;
	call.request_size = sizeof(info);
	call.response_capacity = sizeof(struct terminal_get_info_response);
	cr_assert(dispatch_request(&server, terminal, input, &call, (const uint8_t*)&info));
	cr_assert_eq(replies[2], SYSCALL_STATUS_OK);
	cr_assert_eq(reply_sizes[2], sizeof(struct terminal_get_info_response));

	call.call_id = 3u;
	call.rights = CAP_CALL | CAP_MANAGE;
	call.request_size = sizeof(discard);
	call.response_capacity = 0u;
	cr_assert(dispatch_request(&server, terminal, input, &call, (const uint8_t*)&discard));
	cr_assert_eq(replies[3], SYSCALL_STATUS_UNAVAILABLE);
	pthread_mutex_lock(&mutex);
	hold_discard = false;
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	cr_assert_eq(thread_join(TEST_THREAD, NULL), SYSCALL_STATUS_OK);
	cr_assert_eq(replies[1], SYSCALL_STATUS_OK);
	cr_assert_not(server.discard_busy);
}
