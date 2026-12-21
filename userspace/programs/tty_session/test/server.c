#include <setjmp.h>
#include <stdlib.h>
#include <string.h>

#include <criterion/criterion.h>

#include "../src/session.c"

#define TEST_ENDPOINT 1u
#define TEST_SELF 2u
#define TEST_TERMINAL 3u
#define TEST_SIGNAL 4u
#define OWNER_PID 20u
#define OTHER_PID 21u
#define TTY_PID 30u
#define PROCESS_PROOF 40u
#define ANCHOR_CAP 41u
#define LEASE_CAP 42u

static syscall_status_t reply_status;
static uint8_t reply_data[CAP_MAX_RESPONSE_SIZE];
static size_t reply_size;
static bool reject_reply, proof_valid, owner_alive, anchor_live, lease_live, preedit_enabled;
static unsigned discarded, unpublished, dropped, interrupted;
static uint64_t clock_ns;
static char output[128];
static size_t output_size;
static struct exclusive_monitor_argument monitor_argument;
static uintptr_t monitor_entry;
static struct transition_request queued_transition;
static uintptr_t transition_entry;
static struct tty_session* callback_session;
static syscall_status_t callback_write_status, callback_read_status, callback_flush_status, callback_attributes_status;
static jmp_buf worker_return;

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	cr_assert_leq(size, sizeof(reply_data));
	cr_assert_eq(data == NULL, size == 0u);
	reply_status = status;
	reply_size = size;
	if (size != 0u) memcpy(reply_data, data, size);
	return reject_reply ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

syscall_status_t cap_publish(channel_id_t endpoint, uint64_t object, process_id_t target, cap_rights_t rights,
		cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(endpoint, TEST_ENDPOINT);
	cr_assert_gt(object, TTY_SESSION_SERVICE_OBJECT_ID);
	cr_assert_eq(target, TTY_PID);
	cr_assert_eq(rights, TTY_SESSION_LEASE_RIGHTS | CAP_DELEGATE | CAP_REVOKE);
	cr_assert_eq(parent, CAP_ID_INVALID);
	anchor_live = true;
	*out = ANCHOR_CAP;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(source, ANCHOR_CAP);
	cr_assert_eq(target, OWNER_PID);
	cr_assert_eq(rights, TTY_SESSION_LEASE_RIGHTS);
	lease_live = true;
	*out = LEASE_CAP;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object) {
	cr_assert_eq(endpoint, TEST_ENDPOINT);
	cr_assert_gt(object, TTY_SESSION_SERVICE_OBJECT_ID);
	anchor_live = lease_live = false;
	unpublished++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke_if_unused(cap_id_t cap) {
	cr_assert_eq(cap, ANCHOR_CAP);
	if (!anchor_live) return SYSCALL_STATUS_BAD_ARGUMENT;
	if (lease_live) return SYSCALL_STATUS_UNAVAILABLE;
	anchor_live = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t cap, bool* out) {
	*out = cap == PROCESS_PROOF && proof_valid;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	if (cap == PROCESS_PROOF) {
		proof_valid = false;
		dropped++;
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_delegated_capability(
		cap_id_t self, cap_id_t capability, cap_rights_t rights, process_id_t delegator, cap_id_t provider, bool* out) {
	cr_assert_eq(self, TEST_SELF);
	cr_assert_eq(rights, CAP_CALL | CAP_READ);
	cr_assert_eq(provider, CAP_ID_INVALID);
	*out = proof_valid && capability == PROCESS_PROOF && delegator == OWNER_PID;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_get_info(cap_id_t cap, struct process_info_response* out) {
	cr_assert_eq(cap, PROCESS_PROOF);
	*out = (struct process_info_response){.pid = OWNER_PID, .thread_count = owner_alive ? 1u : 0u};
	return proof_valid ? SYSCALL_STATUS_OK : SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t process_spawn_detached_thread(
		cap_id_t self, uintptr_t entry, const void* argument, size_t size, const char* name, size_t length) {
	(void)name;
	(void)length;
	cr_assert_eq(self, TEST_SELF);
	if (entry == (uintptr_t)transition_request_thread) {
		cr_assert_eq(size, sizeof(queued_transition));
		memcpy(&queued_transition, argument, size);
		transition_entry = entry;
	}
	else {
		cr_assert_eq(size, sizeof(monitor_argument));
		memcpy(&monitor_argument, argument, size);
		monitor_entry = entry;
	}
	return SYSCALL_STATUS_OK;
}

_Noreturn void thread_exit(uintptr_t code) {
	cr_assert_eq(code, 0u);
	longjmp(worker_return, 1);
}

syscall_status_t terminal_discard_input(cap_id_t terminal) {
	cr_assert_eq(terminal, TEST_TERMINAL);
	discarded++;
	if (callback_session != NULL) {
		struct stream_write_request write = {.header = {.op = STREAM_OP_WRITE}, .size = 0u};
		struct cap_request call = {
			.call_id = 2u,
			.caller = OTHER_PID,
			.object_id = TTY_SESSION_SERVICE_OBJECT_ID,
			.rights = TTY_SESSION_CLIENT_RIGHTS,
			.request_size = sizeof(write),
			.response_capacity = sizeof(struct stream_write_response)
		};
		cr_assert(dispatch_incoming(callback_session, &call, &write));
		callback_write_status = reply_status;
		struct stream_read_request read = {.header = {.op = STREAM_OP_READ}, .size = 1u};
		call.rights = TTY_SESSION_CONTROL_RIGHTS;
		call.request_size = sizeof(read);
		call.response_capacity = 1u;
		cr_assert(dispatch_incoming(callback_session, &call, &read));
		callback_read_status = reply_status;
		call.rights = TTY_SESSION_CLIENT_RIGHTS;
		struct tty_session_flush_request flush = {.header = {.op = TTY_SESSION_OP_FLUSH}, .queues = TTY_FLUSH_INPUT};
		call.request_size = sizeof(flush);
		call.response_capacity = 0u;
		cr_assert(dispatch_incoming(callback_session, &call, &flush));
		callback_flush_status = reply_status;
		struct tty_session_get_attributes_request attributes = {.header = {.op = TTY_SESSION_OP_GET_ATTRIBUTES}};
		call.request_size = sizeof(attributes);
		call.response_capacity = sizeof(struct tty_attributes);
		cr_assert(dispatch_incoming(callback_session, &call, &attributes));
		callback_attributes_status = reply_status;
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t terminal_set_preedit_enabled(cap_id_t terminal, bool enabled) {
	cr_assert_eq(terminal, TEST_TERMINAL);
	preedit_enabled = enabled;
	return SYSCALL_STATUS_OK;
}

syscall_status_t signal_send(cap_id_t cap, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint32_t flags,
		struct signal_send_response* out) {
	(void)a;
	(void)b;
	(void)c;
	(void)d;
	(void)flags;
	(void)out;
	cr_assert_eq(cap, TEST_SIGNAL);
	return SYSCALL_STATUS_OK;
}

syscall_status_t monotonic_time_ns(uint64_t* out) {
	*out = clock_ns;
	return SYSCALL_STATUS_OK;
}

syscall_status_t stream_write(cap_id_t cap, const void* data, size_t size, size_t* written) {
	cr_assert_eq(cap, TEST_TERMINAL);
	cr_assert_leq(size, sizeof(output) - output_size);
	memcpy(output + output_size, data, size);
	output_size += size;
	*written = size;
	return SYSCALL_STATUS_OK;
}

/* The remaining entry points are not needed by these dispatch tests. */
syscall_status_t channel_create(channel_id_t* channel, cap_id_t* signal) {
	(void)channel;
	(void)signal;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t channel_recv(channel_id_t channel, struct cap_request* call, void* data, size_t size, bool* received) {
	(void)channel;
	(void)call;
	(void)data;
	(void)size;
	(void)received;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t channel_event_recv(channel_id_t channel, struct channel_event* event, bool* received) {
	(void)channel;
	(void)event;
	(void)received;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t signal_create(cap_id_t* out) {
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t signal_wait(cap_id_t cap, struct signal_message* out) {
	(void)cap;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t sleep_ms(size_t ms) {
	(void)ms;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t thread_detach(cap_id_t cap) {
	(void)cap;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t process_spawn_thread(cap_id_t cap, uintptr_t entry, const void* data, size_t size, const char* name,
		size_t name_size, cap_id_t* out) {
	(void)cap;
	(void)entry;
	(void)data;
	(void)size;
	(void)name;
	(void)name_size;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t process_self_info(struct self_info* info) {
	(void)info;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t process_kill(cap_id_t cap, uintptr_t code) {
	(void)cap;
	if (code == PROCESS_EXIT_SYSTEM_INTERRUPTED) interrupted++;
	return SYSCALL_STATUS_OK;
}

void display_get_standard_streams(cap_id_t* a, cap_id_t* b, cap_id_t* c) {
	(void)a;
	(void)b;
	(void)c;
}

syscall_status_t display_read(void* data, size_t size, size_t* out) {
	(void)data;
	(void)size;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

struct registry_call_result registry_advertise_with_rights(
		const struct registry_service_selector* selector, cap_id_t cap, cap_rights_t registry, cap_rights_t client) {
	(void)selector;
	(void)cap;
	(void)registry;
	(void)client;
	return (struct registry_call_result){.status = REGISTRY_STATUS_DENIED};
}

syscall_status_t terminal_get_info(cap_id_t cap, struct terminal_get_info_response* out) {
	(void)cap;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t terminal_get_cursor(cap_id_t cap, struct terminal_get_cursor_response* out) {
	(void)cap;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t terminal_get_selection(cap_id_t cap, struct terminal_get_selection_response* out) {
	(void)cap;
	(void)out;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t terminal_set_selection(
		cap_id_t cap, struct terminal_selection_position a, struct terminal_selection_position b) {
	(void)cap;
	(void)a;
	(void)b;
	return SYSCALL_STATUS_OK;
}

syscall_status_t terminal_clear_selection(cap_id_t cap) {
	(void)cap;
	return SYSCALL_STATUS_OK;
}

syscall_status_t terminal_copy_selection(cap_id_t cap) {
	(void)cap;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t terminal_get_clipboard(cap_id_t cap, void* data, size_t capacity, size_t* size) {
	(void)cap;
	(void)data;
	(void)capacity;
	*size = 0u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t terminal_set_clipboard(cap_id_t cap, const void* data, size_t size) {
	(void)cap;
	(void)data;
	(void)size;
	return SYSCALL_STATUS_OK;
}

static struct tty_session new_session(void) {
	struct tty_session session = {
		.endpoint = TEST_ENDPOINT,
		.self_cap = TEST_SELF,
		.terminal_cap = TEST_TERMINAL,
		.input_wakeup_cap = TEST_SIGNAL,
		.session_pid = TTY_PID,
		.input_epoch = 1u,
		.next_object = 2u
	};
	tty_attributes_default(&session.attributes);
	proof_valid = owner_alive = preedit_enabled = true;
	anchor_live = lease_live = reject_reply = false;
	discarded = unpublished = dropped = interrupted = 0u;
	clock_ns = 1000000000u;
	output_size = 0u;
	monitor_entry = transition_entry = 0u;
	callback_session = NULL;
	return session;
}

static bool invoke(struct tty_session* session, process_id_t caller, uint64_t object, cap_rights_t rights,
		const void* request, size_t size, size_t capacity) {
	struct cap_request call = {
		.call_id = 1u,
		.caller = caller,
		.object_id = object,
		.rights = rights,
		.request_size = size,
		.response_capacity = capacity
	};
	reply_status = (syscall_status_t)999u;
	reply_size = 0u;
	return dispatch_request(session, &call, request);
}

static uint64_t acquire(struct tty_session* session) {
	struct tty_session_acquire_exclusive_request request = {
		.header = {.op = TTY_SESSION_OP_ACQUIRE_EXCLUSIVE}, .process_cap = PROCESS_PROOF
	};
	invoke(session,
			OWNER_PID,
			TTY_SESSION_SERVICE_OBJECT_ID,
			TTY_SESSION_OWNER_RIGHTS,
			&request,
			sizeof(request),
			sizeof(struct tty_session_acquire_exclusive_response));
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(((struct tty_session_acquire_exclusive_response*)reply_data)->lease, LEASE_CAP);
	return session->exclusive_object;
}

Test(tty_server, exclusive_lease_blocks_clients_and_restores_attributes) {
	struct tty_session session = new_session();
	uint64_t object = acquire(&session);
	struct tty_session_set_attributes_request set = {
		.header = {.op = TTY_SESSION_OP_SET_ATTRIBUTES}, .action = TTY_ATTRIBUTES_NOW, .attributes = session.attributes
	};
	set.attributes.local_flags &= ~TTY_LOCAL_ECHO;
	invoke(&session, OTHER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CLIENT_RIGHTS, &set, sizeof(set), 0u);
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	invoke(&session, OWNER_PID, object, TTY_SESSION_LEASE_RIGHTS, &set, sizeof(set), 0u);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(session.input_epoch, 2u);
	cr_assert_not(preedit_enabled);
	struct stream_write_request write = {.header = {.op = STREAM_OP_WRITE}, .size = 0u};
	invoke(&session,
			OTHER_PID,
			TTY_SESSION_SERVICE_OBJECT_ID,
			TTY_SESSION_CLIENT_RIGHTS,
			&write,
			sizeof(write),
			sizeof(struct stream_write_response));
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	struct stream_read_request read = {.header = {.op = STREAM_OP_READ}, .size = 1u};
	invoke(&session, OTHER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CLIENT_RIGHTS, &read, sizeof(read), 1u);
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	struct tty_session_release_exclusive_request release = {.header = {.op = TTY_SESSION_OP_RELEASE_EXCLUSIVE}};
	invoke(&session, OWNER_PID, object, TTY_SESSION_LEASE_RIGHTS, &release, sizeof(release), 0u);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert(session.attributes.local_flags & TTY_LOCAL_ECHO);
	cr_assert(preedit_enabled);
	cr_assert_eq(session.exclusive_pid, PROCESS_PID_INVALID);
	cr_assert_eq(discarded, 2u);
	cr_assert_eq(unpublished, 1u);
	cr_assert_eq(dropped, 1u);
}

Test(tty_server, owner_exit_or_lease_drop_restores_the_previous_state) {
	for (unsigned mode = 0u; mode != 2u; mode++) {
		struct tty_session session = new_session();
		(void)acquire(&session);
		session.attributes.local_flags &= ~TTY_LOCAL_ECHO;
		preedit_enabled = false;
		if (mode == 0u) owner_alive = false;
		else lease_live = false;
		cr_assert_neq(monitor_entry, 0u);
		if (setjmp(worker_return) == 0)
			((void (*)(const struct exclusive_monitor_argument*))monitor_entry)(&monitor_argument);
		cr_assert_eq(session.exclusive_pid, PROCESS_PID_INVALID);
		cr_assert(session.attributes.local_flags & TTY_LOCAL_ECHO);
		cr_assert(preedit_enabled);
		cr_assert_eq(unpublished, 1u);
	}
}

Test(tty_server, failed_exclusive_reply_rolls_back_the_lease) {
	struct tty_session session = new_session();
	struct tty_session_acquire_exclusive_request request = {
		.header = {.op = TTY_SESSION_OP_ACQUIRE_EXCLUSIVE}, .process_cap = PROCESS_PROOF
	};
	reject_reply = true;
	cr_assert(invoke(&session,
			OWNER_PID,
			TTY_SESSION_SERVICE_OBJECT_ID,
			TTY_SESSION_OWNER_RIGHTS,
			&request,
			sizeof(request),
			sizeof(struct tty_session_acquire_exclusive_response)));
	cr_assert_eq(session.exclusive_pid, PROCESS_PID_INVALID);
	cr_assert_not(anchor_live);
	cr_assert_not(lease_live);
	cr_assert_eq(dropped, 1u);
}

Test(tty_server, noncanonical_minimum_and_timer_control_completion) {
	struct tty_session session = new_session();
	session.attributes.local_flags &= ~TTY_LOCAL_CANONICAL;
	session.attributes.minimum = 2u;
	session.attributes.timeout_deciseconds = 1u;
	struct stream_read_request read = {.header = {.op = STREAM_OP_READ}, .size = 10u};
	invoke(&session, OWNER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CONTROL_RIGHTS, &read, sizeof(read), 10u);
	cr_assert_eq(reply_status, (syscall_status_t)999u);
	(void)tty_input_receive(&session.input, &session.attributes, 'x');
	session.input_generation++;
	service_pending_reads(&session);
	cr_assert_eq(reply_status, (syscall_status_t)999u);
	clock_ns += 100000001u;
	service_pending_reads(&session);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, 1u);
	cr_assert_eq(reply_data[0], 'x');
}

Test(tty_server, rejects_invalid_attribute_action) {
	struct tty_session session = new_session();
	struct tty_session_set_attributes_request set = {
		.header = {.op = TTY_SESSION_OP_SET_ATTRIBUTES},
		.action = (enum tty_attribute_action) - 1,
		.attributes = session.attributes,
	};
	invoke(&session, OWNER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CLIENT_RIGHTS, &set, sizeof(set), 0u);
	cr_assert_eq(reply_status, SYSCALL_STATUS_BAD_ARGUMENT);
}

Test(tty_server, full_input_queue_does_not_block_control_characters) {
	struct tty_session session = new_session();
	for (size_t i = 0u; i < TTY_INPUT_CAPACITY; i++) (void)tty_input_receive(&session.input, &session.attributes, '\n');
	cr_assert_eq(session.input.count, TTY_INPUT_CAPACITY);

	lock_input_ready(&session);
	struct tty_input_action action =
			tty_input_receive(&session.input, &session.attributes, session.attributes.control[TTY_CONTROL_INTERRUPT]);
	session_unlock(&session);
	cr_assert(action.interrupt);
	cr_assert_eq(session.input.count, 0u);
}

Test(tty_server, exclusive_lease_requires_owner_rights_and_a_direct_process_proof) {
	struct tty_session session = new_session();
	struct tty_session_acquire_exclusive_request request = {
		.header = {.op = TTY_SESSION_OP_ACQUIRE_EXCLUSIVE}, .process_cap = PROCESS_PROOF
	};
	invoke(&session,
			OWNER_PID,
			TTY_SESSION_SERVICE_OBJECT_ID,
			TTY_SESSION_CLIENT_RIGHTS,
			&request,
			sizeof(request),
			sizeof(struct tty_session_acquire_exclusive_response));
	cr_assert_eq(reply_status, SYSCALL_STATUS_DENIED);

	proof_valid = false;
	invoke(&session,
			OWNER_PID,
			TTY_SESSION_SERVICE_OBJECT_ID,
			TTY_SESSION_OWNER_RIGHTS,
			&request,
			sizeof(request),
			sizeof(struct tty_session_acquire_exclusive_response));
	cr_assert_eq(reply_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(session.exclusive_pid, PROCESS_PID_INVALID);
	cr_assert_not(anchor_live);
}

Test(tty_server, only_the_lease_owner_can_write_during_exclusive_access) {
	struct tty_session session = new_session();
	uint64_t object = acquire(&session);
	uint8_t data[sizeof(struct stream_write_request) + 2u] = {0};
	struct stream_write_request* request = (void*)data;
	request->header.op = STREAM_OP_WRITE;
	request->size = 2u;
	memcpy(request->data, "x\n", 2u);

	invoke(&session,
			OTHER_PID,
			object,
			TTY_SESSION_LEASE_RIGHTS,
			data,
			sizeof(data),
			sizeof(struct stream_write_response));
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	invoke(&session,
			OWNER_PID,
			object,
			TTY_SESSION_LEASE_RIGHTS,
			data,
			sizeof(data),
			sizeof(struct stream_write_response));
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(((struct stream_write_response*)reply_data)->size, 2u);
	cr_assert_eq(output_size, 3u);
	cr_assert_arr_eq(output, "x\r\n", 3u);
}

Test(tty_server, noncanonical_reads_cover_immediate_timed_and_minimum_modes) {
	struct tty_session session = new_session();
	session.attributes.local_flags &= ~TTY_LOCAL_CANONICAL;
	struct stream_read_request read = {.header = {.op = STREAM_OP_READ}, .size = 4u};

	session.attributes.minimum = 0u;
	session.attributes.timeout_deciseconds = 0u;
	invoke(&session, OWNER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CONTROL_RIGHTS, &read, sizeof(read), 4u);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, 0u);

	session.attributes.timeout_deciseconds = 1u;
	invoke(&session, OWNER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CONTROL_RIGHTS, &read, sizeof(read), 4u);
	cr_assert_eq(reply_status, (syscall_status_t)999u);
	clock_ns += 100000001u;
	service_pending_reads(&session);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, 0u);

	session.attributes.minimum = 2u;
	session.attributes.timeout_deciseconds = 0u;
	invoke(&session, OWNER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CONTROL_RIGHTS, &read, sizeof(read), 4u);
	(void)tty_input_receive(&session.input, &session.attributes, 'a');
	session.input_generation++;
	service_pending_reads(&session);
	cr_assert_eq(reply_status, (syscall_status_t)999u);
	(void)tty_input_receive(&session.input, &session.attributes, 'b');
	session.input_generation++;
	service_pending_reads(&session);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, 2u);
	cr_assert_arr_eq(reply_data, "ab", 2u);
}

Test(tty_server, noncanonical_interbyte_timeout_restarts_on_each_byte) {
	struct tty_session session = new_session();
	session.attributes.local_flags &= ~TTY_LOCAL_CANONICAL;
	session.attributes.minimum = 3u;
	session.attributes.timeout_deciseconds = 1u;
	struct stream_read_request read = {.header = {.op = STREAM_OP_READ}, .size = 4u};
	invoke(&session, OWNER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CONTROL_RIGHTS, &read, sizeof(read), 4u);
	(void)tty_input_receive(&session.input, &session.attributes, 'a');
	session.input_generation++;
	service_pending_reads(&session);
	clock_ns += 75000000u;
	(void)tty_input_receive(&session.input, &session.attributes, 'b');
	session.input_generation++;
	service_pending_reads(&session);
	clock_ns += 75000000u;
	service_pending_reads(&session);
	cr_assert_eq(reply_status, (syscall_status_t)999u);
	clock_ns += 25000001u;
	service_pending_reads(&session);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, 2u);
	cr_assert_arr_eq(reply_data, "ab", 2u);
}

Test(tty_server, canonical_eof_completes_a_pending_read_with_an_empty_reply) {
	struct tty_session session = new_session();
	struct stream_read_request read = {.header = {.op = STREAM_OP_READ}, .size = 4u};
	invoke(&session, OWNER_PID, TTY_SESSION_SERVICE_OBJECT_ID, TTY_SESSION_CONTROL_RIGHTS, &read, sizeof(read), 4u);
	cr_assert_eq(reply_status, (syscall_status_t)999u);

	(void)tty_input_receive(&session.input, &session.attributes, session.attributes.control[TTY_CONTROL_EOF]);
	service_pending_reads(&session);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, 0u);
	cr_assert_eq(session.input.count, 0u);
}

Test(tty_server, stale_interrupt_cannot_cross_exclusive_transitions) {
	struct tty_session session = new_session();
	session.foreground_pid = OTHER_PID;
	session.foreground_process_cap = PROCESS_PROOF;
	session.foreground_interrupt_pending = true;
	uint64_t old_epoch = session.input_epoch;
	uint64_t attributes = session.attribute_generation;
	uint64_t object = acquire(&session);
	cr_assert_not(session.foreground_interrupt_pending);

	deliver_interrupt(&session, old_epoch, attributes);
	cr_assert_eq(interrupted, 0u);
	cr_assert_eq(session.input.count, 0u);

	uint64_t lease_epoch = session.input_epoch;
	uint64_t lease_attributes = session.attribute_generation;
	deliver_interrupt(&session, lease_epoch, lease_attributes);
	cr_assert_eq(interrupted, 0u);
	cr_assert_eq(session.input.count, 1u);
	struct tty_session_release_exclusive_request release = {.header = {.op = TTY_SESSION_OP_RELEASE_EXCLUSIVE}};
	invoke(&session, OWNER_PID, object, TTY_SESSION_LEASE_RIGHTS, &release, sizeof(release), 0u);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(session.input.count, 0u);
	deliver_interrupt(&session, lease_epoch, lease_attributes);
	cr_assert_eq(interrupted, 0u);
	cr_assert_eq(session.input.count, 0u);
}

Test(tty_server, interrupt_from_old_attributes_is_discarded) {
	struct tty_session session = new_session();
	session.foreground_pid = OTHER_PID;
	session.foreground_process_cap = PROCESS_PROOF;
	uint64_t attributes = session.attribute_generation;
	session.attribute_generation++;
	deliver_interrupt(&session, session.input_epoch, attributes);
	cr_assert_eq(interrupted, 0u);
	cr_assert_not(session.foreground_interrupt_pending);
}

Test(tty_server, upstream_callbacks_during_a_flush_do_not_block_the_request_loop, .timeout = 3) {
	struct tty_session session = new_session();
	struct tty_session_flush_request flush = {.header = {.op = TTY_SESSION_OP_FLUSH}, .queues = TTY_FLUSH_INPUT};
	struct cap_request call = {
		.call_id = 1u,
		.caller = OWNER_PID,
		.object_id = TTY_SESSION_SERVICE_OBJECT_ID,
		.rights = TTY_SESSION_CLIENT_RIGHTS,
		.request_size = sizeof(flush),
		.response_capacity = 0u
	};
	callback_session = &session;
	cr_assert(dispatch_incoming(&session, &call, &flush));
	cr_assert_neq(transition_entry, 0u);
	cr_assert(session.transition_request_busy);
	if (setjmp(worker_return) == 0) ((void (*)(void*))transition_entry)(&queued_transition);
	cr_assert_eq(callback_write_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(callback_read_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(callback_flush_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(callback_attributes_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_not(session.input_paused);
	cr_assert_not(session.transition_request_busy);
	cr_assert_eq(discarded, 1u);
}
