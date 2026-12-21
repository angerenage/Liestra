#include "session.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <base/cap.h>
#include <base/channel.h>
#include <base/process.h>

#include <protocol/tty_session.h>
#include <system/capability.h>
#include <system/channel.h>
#include <system/display.h>
#include <system/process.h>
#include <system/signal.h>
#include <system/thread.h>
#include <system/time.h>
#include <runtime/registry_publication.h>
#include <runtime/stream.h>

#include <terminal/client.h>
#include <terminal/protocol.h>

#include "discipline.h"

#define TTY_SESSION_PROTOCOL_VERSION_MAJOR 1u
#define TTY_SESSION_PROTOCOL_VERSION_MINOR 0u
#define TTY_SESSION_SERVICE_OBJECT_ID 1u
#define TTY_SESSION_PENDING_CAPACITY 64u
#define TTY_SESSION_PROCESS_POLL_DELAY_MS 100u

struct pending_read {
	cap_call_id_t call_id;
	process_id_t caller;
	size_t size;
	uint64_t deadline;
	uint64_t input_generation;
};

struct tty_session {
	cap_id_t self_cap;
	cap_id_t terminal_cap;
	channel_id_t endpoint;
	cap_id_t activity_cap;
	cap_id_t input_wakeup_cap;
	cap_id_t service_cap;
	process_id_t session_pid;
	process_id_t foreground_pid;
	cap_id_t foreground_process_cap;
	cap_id_t retired_process_cap;
	cap_id_t busy_process_cap;
	bool foreground_interrupt_pending;
	bool input_paused;
	uint64_t input_epoch;
	uint64_t input_generation;
	uint64_t attribute_generation;
	struct tty_attributes attributes;
	struct tty_input_queue input;
	struct tty_attributes saved_attributes;
	process_id_t exclusive_pid;
	cap_id_t exclusive_process_cap;
	cap_id_t exclusive_lease;
	uint64_t exclusive_object;
	uint64_t next_object;
	struct pending_read pending[TTY_SESSION_PENDING_CAPACITY];
	size_t pending_head;
	size_t pending_count;
	bool locked;
	bool transition_locked;
	bool transition_request_busy;
};

struct foreground_monitor_argument {
	struct tty_session* session;
	process_id_t process_id;
	cap_id_t process_cap;
};

struct exclusive_monitor_argument {
	struct tty_session* session;
	uint64_t object;
	cap_id_t process;
	cap_id_t anchor;
};

static void fail_session(struct tty_session* session, const char* message);

/* Serialize input, pending reads, and foreground ownership. */
static void session_lock(struct tty_session* session) {
	while (__atomic_test_and_set(&session->locked, __ATOMIC_ACQUIRE)) __asm__ volatile("" ::: "memory");
}

/* Release the session state lock. */
static void session_unlock(struct tty_session* session) {
	__atomic_clear(&session->locked, __ATOMIC_RELEASE);
}

/* Serialize foreground transitions that release the state lock for terminal calls. */
static void transition_lock(struct tty_session* session) {
	while (__atomic_test_and_set(&session->transition_locked, __ATOMIC_ACQUIRE)) __asm__ volatile("" ::: "memory");
}

static void transition_unlock(struct tty_session* session) {
	__atomic_clear(&session->transition_locked, __ATOMIC_RELEASE);
}

/* Do not wait for a checkpoint that may itself be waiting for this request. */
static bool transition_lock_request(struct tty_session* session) {
	while (__atomic_test_and_set(&session->transition_locked, __ATOMIC_ACQUIRE)) {
		session_lock(session);
		bool paused = session->input_paused;
		session_unlock(session);
		if (paused) return false;
	}
	return true;
}

/* Complete one request through the session endpoint. */
static bool reply(const struct cap_request* call, const void* response, size_t response_size, syscall_status_t status) {
	if (status != SYSCALL_STATUS_OK && status != SYSCALL_STATUS_BAD_ARGUMENT && status != SYSCALL_STATUS_DENIED &&
			status != SYSCALL_STATUS_FAILED && status != SYSCALL_STATUS_UNAVAILABLE)
		status = SYSCALL_STATUS_FAILED;
	return channel_reply(call->call_id, response, response_size, status) == SYSCALL_STATUS_OK;
}

/* Discard bytes owned by the previous foreground epoch. */
static void discard_input(struct tty_session* session) {
	tty_input_flush(&session->input);
}

/* Wake the input worker after a paused transition. */
static bool notify_input_worker(struct tty_session* session) {
	struct signal_send_response response;

	return signal_send(session->input_wakeup_cap, 1u, 0u, 0u, 0u, SIGNAL_SEND_FLAG_COALESCE, &response) ==
	       SYSCALL_STATUS_OK;
}

/* Drop a process capability unless reaping the process already destroyed it. */
static bool drop_process_capability(cap_id_t capability) {
	bool valid;

	if (capability == CAP_ID_INVALID) return true;
	if (cap_valid(capability, &valid) != SYSCALL_STATUS_OK) return false;
	return !valid || cap_drop(capability) == SYSCALL_STATUS_OK;
}

/* Complete queued reads belonging to the current foreground process. */
static void service_pending_reads(struct tty_session* session) {
	uint8_t response[CAP_MAX_RESPONSE_SIZE];
	uint64_t now;
	if (monotonic_time_ns(&now) != SYSCALL_STATUS_OK) fail_session(session, "input clock failed");

	session_lock(session);
	while (session->pending_count != 0u) {
		struct pending_read* pending = &session->pending[session->pending_head];

		size_t count, items;
		bool available =
				tty_input_available(&session->input, &session->attributes, pending->size, response, &count, &items);

		bool canonical = (session->attributes.local_flags & TTY_LOCAL_CANONICAL) != 0u;
		if (!canonical) {
			size_t minimum = session->attributes.minimum;
			if (minimum > pending->size) minimum = pending->size;

			uint64_t interval = (uint64_t)session->attributes.timeout_deciseconds * 100000000u;
			if (interval != 0u && (minimum == 0u || count != 0u) &&
					(pending->deadline == 0u ||
							(minimum != 0u && pending->input_generation != session->input_generation))) {
				pending->deadline = UINT64_MAX - now < interval ? UINT64_MAX : now + interval;
				pending->input_generation = session->input_generation;
			}

			available = (items != 0u && count == 0u) || (minimum == 0u && interval == 0u) ||
			            (count != 0u && (minimum == 0u || count >= minimum)) ||
			            (pending->deadline != 0u && now >= pending->deadline);
		}
		if (!available) break;

		if (channel_reply(pending->call_id, count != 0u ? response : NULL, count, SYSCALL_STATUS_OK) ==
				SYSCALL_STATUS_OK)
			tty_input_consume(&session->input, items);
		session->pending_head = (session->pending_head + 1u) % TTY_SESSION_PENDING_CAPACITY;
		session->pending_count--;
	}
	session_unlock(session);
}

/* Reject reads left behind by the previous foreground process. */
static void reject_pending_reads(struct tty_session* session) {
	while (session->pending_count != 0u) {
		struct pending_read* pending = &session->pending[session->pending_head];
		(void)channel_reply(pending->call_id, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
		session->pending_head = (session->pending_head + 1u) % TTY_SESSION_PENDING_CAPACITY;
		session->pending_count--;
	}
}

/* Terminate the session after an unrecoverable terminal-input failure. */
static void fail_session(struct tty_session* session, const char* message) {
	printf("tty session: %s\n", message);
	(void)process_kill(session->self_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	thread_exit(1u);
}

/* Acquire the state lock when input ingestion is not paused. */
static void lock_input_ready(struct tty_session* session) {
	for (;;) {
		struct signal_message message;

		session_lock(session);
		if (!session->input_paused) return;
		session_unlock(session);
		if (signal_wait(session->input_wakeup_cap, &message) != SYSCALL_STATUS_OK)
			fail_session(session, "input availability wait failed");
	}
}

/* Pause byte ingestion and flush the terminal's upstream queue for a foreground transition. */
static bool pause_and_discard_input(struct tty_session* session) {
	session_lock(session);
	session->input_paused = true;
	session->input_epoch++;
	if (session->input_epoch == 0u) session->input_epoch = 1u;
	session_unlock(session);
	if (terminal_discard_input(session->terminal_cap) == SYSCALL_STATUS_OK) return true;
	session_lock(session);
	session->input_paused = false;
	session_unlock(session);
	(void)notify_input_worker(session);
	return false;
}

/* Attempt to terminate a process capability that may already have been reaped. */
static syscall_status_t interrupt_process(cap_id_t process_cap) {
	bool valid;

	if (process_cap == CAP_ID_INVALID) return SYSCALL_STATUS_OK;
	if (cap_valid(process_cap, &valid) != SYSCALL_STATUS_OK) return SYSCALL_STATUS_FAILED;
	if (!valid) return SYSCALL_STATUS_OK;
	return process_kill(process_cap, PROCESS_EXIT_SYSTEM_INTERRUPTED);
}

/* Release a process capability retired while an interrupt was in progress. */
static void finish_process_interrupt(struct tty_session* session, cap_id_t process_cap) {
	for (;;) {
		cap_id_t retired = CAP_ID_INVALID;
		cap_id_t next = CAP_ID_INVALID;

		session_lock(session);
		if (session->busy_process_cap == process_cap) session->busy_process_cap = CAP_ID_INVALID;
		if (session->retired_process_cap == process_cap) {
			retired = session->retired_process_cap;
			session->retired_process_cap = CAP_ID_INVALID;
		}
		if (session->foreground_interrupt_pending && session->foreground_process_cap != CAP_ID_INVALID &&
				session->busy_process_cap == CAP_ID_INVALID) {
			next = session->foreground_process_cap;
			session->busy_process_cap = next;
			session->foreground_interrupt_pending = false;
		}
		session_unlock(session);
		if (!drop_process_capability(retired)) printf("tty session: retired process capability drop failed\n");
		if (next == CAP_ID_INVALID) return;
		syscall_status_t status = interrupt_process(next);
		if (status != SYSCALL_STATUS_OK && status != SYSCALL_STATUS_UNAVAILABLE &&
				status != SYSCALL_STATUS_BAD_ARGUMENT)
			printf("tty session: foreground interrupt failed: %u\n", (unsigned)status);
		process_cap = next;
	}
}

/* Output is synchronous; report progress in source bytes after translation. */
static syscall_status_t write_terminal(cap_id_t terminal, const struct tty_attributes* attributes, const uint8_t* data,
		size_t size, size_t* out_written) {
	size_t offset = 0u;
	syscall_status_t status = SYSCALL_STATUS_OK;

	bool translate = (attributes->output_flags & (TTY_OUTPUT_POSTPROCESS | TTY_OUTPUT_NL_TO_CRNL)) ==
	                 (TTY_OUTPUT_POSTPROCESS | TTY_OUTPUT_NL_TO_CRNL);

	while (offset < size) {
		bool newline = translate && data[offset] == '\n';
		size_t length = 1u, written = 0u;
		if (!newline)
			while (offset + length < size && (!translate || data[offset + length] != '\n')) length++;

		status = stream_write(
				terminal, newline ? (const uint8_t*)"\r\n" : data + offset, newline ? 2u : length, &written);
		if (status != SYSCALL_STATUS_OK) break;

		if (newline) {
			offset++;
			if (written == 1u) {
				size_t remaining = 0u;
				status = stream_write(terminal, "\n", 1u, &remaining);
				if (status != SYSCALL_STATUS_OK || remaining != 1u) break;
			}
		}
		else {
			offset += written;
			if (written != length) break;
		}
	}

	*out_written = offset;
	return offset != 0u ? SYSCALL_STATUS_OK : status;
}

static void deliver_interrupt(struct tty_session* session, uint64_t epoch, uint64_t attribute_generation) {
	cap_id_t process_cap = CAP_ID_INVALID;

	transition_lock(session);
	session_lock(session);
	if (session->input_paused || session->input_epoch != epoch ||
			session->attribute_generation != attribute_generation) {
		session_unlock(session);
		transition_unlock(session);
		return;
	}
	reject_pending_reads(session);
	if (session->exclusive_pid != PROCESS_PID_INVALID || session->foreground_pid == PROCESS_PID_INVALID) {
		struct tty_attributes raw = session->attributes;
		raw.local_flags &= ~(TTY_LOCAL_SIGNALS | TTY_LOCAL_CANONICAL | TTY_LOCAL_ECHO);
		(void)tty_input_receive(&session->input, &raw, session->attributes.control[TTY_CONTROL_INTERRUPT]);
		session->input_generation++;
	}
	else if (session->foreground_process_cap == CAP_ID_INVALID) {
		session->foreground_interrupt_pending = true;
	}
	else if (session->busy_process_cap == CAP_ID_INVALID) {
		process_cap = session->foreground_process_cap;
		session->busy_process_cap = process_cap;
	}
	else if (session->busy_process_cap != session->foreground_process_cap) {
		session->foreground_interrupt_pending = true;
	}
	session_unlock(session);

	if (!notify_input_worker(session)) fail_session(session, "interrupt input notification failed");
	service_pending_reads(session);

	if (process_cap != CAP_ID_INVALID) {
		syscall_status_t status = interrupt_process(process_cap);
		if (status != SYSCALL_STATUS_OK && status != SYSCALL_STATUS_UNAVAILABLE &&
				status != SYSCALL_STATUS_BAD_ARGUMENT)
			printf("tty session: foreground interrupt failed: %u\n", (unsigned)status);
		finish_process_interrupt(session, process_cap);
	}
	transition_unlock(session);
}

/* Consume ordinary terminal input continuously. */
static void input_thread(void* opaque) {
	struct tty_session* session = *(struct tty_session**)opaque;

	for (;;) {
		uint8_t byte;
		size_t size = 0u;
		uint64_t epoch;
		syscall_status_t status;

		lock_input_ready(session);
		epoch = session->input_epoch;
		session_unlock(session);

		status = display_read(&byte, 1u, &size);
		if (status == SYSCALL_STATUS_UNAVAILABLE) continue;
		if (status != SYSCALL_STATUS_OK || size != 1u) fail_session(session, "terminal input failed");

		session_lock(session);
		if (session->input_paused || session->input_epoch != epoch) {
			session_unlock(session);
			continue;
		}

		size_t before = session->input.count;
		struct tty_input_action action = tty_input_receive(&session->input, &session->attributes, byte);
		uint64_t attribute_generation = session->attribute_generation;
		if (session->input.count != before) session->input_generation++;
		session_unlock(session);

		if (action.interrupt) {
			deliver_interrupt(session, epoch, attribute_generation);
			continue;
		}

		if (action.echo_byte || action.erase != 0u) {
			transition_lock(session);
			session_lock(session);
			bool current = !session->input_paused && session->input_epoch == epoch &&
			               session->attribute_generation == attribute_generation;
			struct tty_attributes attributes = session->attributes;
			session_unlock(session);

			if (current) {
				size_t written;
				if (action.echo_byte &&
						write_terminal(session->terminal_cap, &attributes, &action.echo, 1u, &written) !=
								SYSCALL_STATUS_OK)
					fail_session(session, "input echo failed");

				for (size_t i = 0u; i < action.erase; i++)
					if (write_terminal(session->terminal_cap, &attributes, (const uint8_t*)"\b \b", 3u, &written) !=
							SYSCALL_STATUS_OK)
						fail_session(session, "input erase echo failed");
			}
			transition_unlock(session);
		}
		service_pending_reads(session);
	}
}

/* A single bounded worker completes noncanonical reads whose timers expire. */
static void read_timer_thread(void* opaque) {
	struct tty_session* session = *(struct tty_session**)opaque;
	for (;;) {
		if (sleep_ms(100u) != SYSCALL_STATUS_OK) fail_session(session, "read timer failed");
		service_pending_reads(session);
	}
}

/* Clear foreground ownership after the retained process reaches its exited state. */
static void foreground_monitor(void* opaque) {
	const struct foreground_monitor_argument* argument = opaque;
	struct tty_session* session = argument->session;
	cap_id_t process_cap = argument->process_cap;

	for (;;) {
		struct process_info_response info;
		syscall_status_t status = process_get_info(process_cap, &info);
		if (status == SYSCALL_STATUS_OK && info.pid == argument->process_id && info.thread_count != 0u) {
			if (sleep_ms(TTY_SESSION_PROCESS_POLL_DELAY_MS) != SYSCALL_STATUS_OK)
				fail_session(session, "foreground monitor delay failed");
			continue;
		}
		if (status != SYSCALL_STATUS_OK && status != SYSCALL_STATUS_UNAVAILABLE &&
				status != SYSCALL_STATUS_BAD_ARGUMENT)
			fail_session(session, "foreground process query failed");
		break;
	}

	transition_lock(session);
	session_lock(session);
	if (session->foreground_pid != argument->process_id || session->foreground_process_cap != process_cap) {
		session_unlock(session);
		transition_unlock(session);
		thread_exit(0u);
	}
	if (session->exclusive_pid != PROCESS_PID_INVALID) {
		session->foreground_process_cap = CAP_ID_INVALID;
		session->foreground_pid = PROCESS_PID_INVALID;
		session->foreground_interrupt_pending = false;
		if (session->busy_process_cap == process_cap) {
			session->retired_process_cap = process_cap;
			process_cap = CAP_ID_INVALID;
		}

		session_unlock(session);
		if (!drop_process_capability(process_cap)) printf("tty session: exited process capability drop failed\n");
		transition_unlock(session);

		thread_exit(0u);
	}
	session_unlock(session);
	if (!pause_and_discard_input(session)) {
		transition_unlock(session);
		fail_session(session, "foreground exit input discard failed");
	}

	session_lock(session);
	reject_pending_reads(session);
	discard_input(session);
	session->foreground_process_cap = CAP_ID_INVALID;
	session->foreground_pid = PROCESS_PID_INVALID;
	session->foreground_interrupt_pending = false;
	if (session->busy_process_cap == process_cap) {
		session->retired_process_cap = process_cap;
		process_cap = CAP_ID_INVALID;
	}
	session->input_paused = false;
	session_unlock(session);
	if (!drop_process_capability(process_cap)) printf("tty session: exited process capability drop failed\n");
	if (!notify_input_worker(session)) {
		transition_unlock(session);
		fail_session(session, "foreground exit input notification failed");
	}
	transition_unlock(session);
	thread_exit(0u);
}

/* Handle one generic Stream read from the foreground process. */
static bool dispatch_read(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct stream_read_request request;

	if ((call->rights & CAP_READ) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(request)) return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	memcpy(&request, data, sizeof(request));
	if (request.header.op != STREAM_OP_READ || request.reserved != 0u || request.size > CAP_MAX_RESPONSE_SIZE ||
			request.size > call->response_capacity)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	if (request.size == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_OK);

	session_lock(session);
	if (session->input_paused) {
		session_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	}
	if (session->exclusive_pid != PROCESS_PID_INVALID) {
		if (call->caller != session->exclusive_pid || call->object_id != session->exclusive_object) {
			session_unlock(session);
			return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
		}
	}
	else if (session->foreground_pid == PROCESS_PID_INVALID) {
		if ((call->rights & CAP_MANAGE) == 0u) {
			session_unlock(session);
			return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		}
	}
	else if (call->caller != session->foreground_pid) {
		session_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	}

	if (session->pending_count == TTY_SESSION_PENDING_CAPACITY) {
		session_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	}

	size_t tail = (session->pending_head + session->pending_count) % TTY_SESSION_PENDING_CAPACITY;
	session->pending[tail] = (struct pending_read){
		.call_id = call->call_id,
		.caller = call->caller,
		.size = (size_t)request.size,
	};
	session->pending_count++;
	session_unlock(session);

	service_pending_reads(session);
	return true;
}

static bool dispatch_write(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct stream_write_request request;
	struct stream_write_response response = {0};

	if ((call->rights & CAP_WRITE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);

	if (call->request_size < sizeof(request) || call->response_capacity < sizeof(response))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	memcpy(&request, data, sizeof(request));
	if (request.reserved != 0u || request.size > CAP_MAX_REQUEST_SIZE - sizeof(request) ||
			call->request_size != sizeof(request) + request.size)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	if (!transition_lock_request(session)) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	session_lock(session);
	bool allowed = session->exclusive_pid == PROCESS_PID_INVALID ||
	               (call->caller == session->exclusive_pid && call->object_id == session->exclusive_object);
	struct tty_attributes attributes = session->attributes;
	session_unlock(session);

	if (!allowed) {
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	}

	size_t written = 0u;
	syscall_status_t status = write_terminal(
			session->terminal_cap, &attributes, (const uint8_t*)data + sizeof(request), request.size, &written);
	transition_unlock(session);

	response.size = written;
	return reply(call,
			status == SYSCALL_STATUS_OK ? &response : NULL,
			status == SYSCALL_STATUS_OK ? sizeof(response) : 0u,
			status);
}

/* Forward a terminal-dimensions query through the session. */
static bool dispatch_get_info(struct tty_session* session, const struct cap_request* call) {
	struct terminal_get_info_response terminal_info;
	struct tty_session_get_info_response response;

	if ((call->rights & CAP_READ) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_get_info_request) || call->response_capacity < sizeof(response))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	syscall_status_t status = terminal_get_info(session->terminal_cap, &terminal_info);
	if (status != SYSCALL_STATUS_OK) return reply(call, NULL, 0u, status);
	response = (struct tty_session_get_info_response){
		.columns = terminal_info.columns,
		.rows = terminal_info.rows,
		.session_pid = session->session_pid,
	};
	return reply(call, &response, sizeof(response), SYSCALL_STATUS_OK);
}

/* Forward a terminal-cursor query through the session. */
static bool dispatch_get_cursor(struct tty_session* session, const struct cap_request* call) {
	struct terminal_get_cursor_response terminal_cursor;
	struct tty_session_get_cursor_response response;

	if ((call->rights & CAP_READ) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_get_cursor_request) ||
			call->response_capacity < sizeof(response))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	syscall_status_t status = terminal_get_cursor(session->terminal_cap, &terminal_cursor);
	if (status != SYSCALL_STATUS_OK) return reply(call, NULL, 0u, status);
	response = (struct tty_session_get_cursor_response){
		.column = terminal_cursor.column,
		.row = terminal_cursor.row,
		.line = terminal_cursor.line,
	};
	return reply(call, &response, sizeof(response), SYSCALL_STATUS_OK);
}

/* Forward a terminal-selection query through the session. */
static bool dispatch_get_selection(struct tty_session* session, const struct cap_request* call) {
	struct terminal_get_selection_response terminal_selection;
	struct tty_session_get_selection_response response;

	if ((call->rights & CAP_READ) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_get_selection_request) ||
			call->response_capacity < sizeof(response))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	syscall_status_t status = terminal_get_selection(session->terminal_cap, &terminal_selection);
	if (status != SYSCALL_STATUS_OK) return reply(call, NULL, 0u, status);
	response = (struct tty_session_get_selection_response){
		.anchor = {.line = terminal_selection.anchor.line, .column = terminal_selection.anchor.column},
		.focus = {.line = terminal_selection.focus.line, .column = terminal_selection.focus.column},
	};
	return reply(call, &response, sizeof(response), SYSCALL_STATUS_OK);
}

/* Forward a controlling shell's selection replacement to the terminal. */
static bool dispatch_set_selection(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct tty_session_set_selection_request request;
	struct terminal_selection_position anchor;
	struct terminal_selection_position focus;

	if ((call->rights & CAP_MANAGE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	memcpy(&request, data, sizeof(request));
	if (request.anchor.line == 0u || request.focus.line == 0u ||
			(request.anchor.line == request.focus.line && request.anchor.column == request.focus.column))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	anchor = (struct terminal_selection_position){.line = request.anchor.line, .column = request.anchor.column};
	focus = (struct terminal_selection_position){.line = request.focus.line, .column = request.focus.column};
	return reply(call, NULL, 0u, terminal_set_selection(session->terminal_cap, anchor, focus));
}

/* Forward a controlling shell's selection clear to the terminal. */
static bool dispatch_clear_selection(struct tty_session* session, const struct cap_request* call) {
	if ((call->rights & CAP_MANAGE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_clear_selection_request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	return reply(call, NULL, 0u, terminal_clear_selection(session->terminal_cap));
}

static bool dispatch_copy_selection(struct tty_session* session, const struct cap_request* call) {
	if ((call->rights & CAP_MANAGE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_copy_selection_request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	return reply(call, NULL, 0u, terminal_copy_selection(session->terminal_cap));
}

/* Forward a clipboard query through the session. */
static bool dispatch_get_clipboard(struct tty_session* session, const struct cap_request* call) {
	uint8_t response_data[CAP_MAX_RESPONSE_SIZE];
	struct tty_session_get_clipboard_response* response = (void*)response_data;
	size_t size;
	size_t response_size;

	if ((call->rights & CAP_READ) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_get_clipboard_request))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	syscall_status_t status =
			terminal_get_clipboard(session->terminal_cap, response->text, TTY_SESSION_CLIPBOARD_CAPACITY, &size);
	if (status != SYSCALL_STATUS_OK) return reply(call, NULL, 0u, status);
	response_size = sizeof(*response) + size;
	if (call->response_capacity < response_size) return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	response->size = (uint32_t)size;
	response->reserved = 0u;
	return reply(call, response, response_size, SYSCALL_STATUS_OK);
}

/* Forward a controlling shell's clipboard replacement to the terminal. */
static bool dispatch_set_clipboard(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct tty_session_set_clipboard_request request;

	if ((call->rights & CAP_MANAGE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size < sizeof(request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	memcpy(&request, data, sizeof(request));
	if (request.reserved != 0u || request.size > TTY_SESSION_CLIPBOARD_CAPACITY ||
			call->request_size != sizeof(request) + request.size)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	return reply(call,
			NULL,
			0u,
			terminal_set_clipboard(session->terminal_cap, (const uint8_t*)data + sizeof(request), request.size));
}

static bool exclusive_access(const struct tty_session* session, const struct cap_request* call) {
	return session->exclusive_pid == PROCESS_PID_INVALID ||
	       (call->caller == session->exclusive_pid && call->object_id == session->exclusive_object);
}

static bool dispatch_get_attributes(struct tty_session* session, const struct cap_request* call) {
	if ((call->rights & (CAP_READ | CAP_WRITE)) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_get_attributes_request) ||
			call->response_capacity < sizeof(struct tty_attributes))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	session_lock(session);
	bool allowed = exclusive_access(session, call);
	struct tty_attributes attributes = session->attributes;
	session_unlock(session);

	return reply(call,
			allowed ? &attributes : NULL,
			allowed ? sizeof(attributes) : 0u,
			allowed ? SYSCALL_STATUS_OK : SYSCALL_STATUS_UNAVAILABLE);
}

static bool dispatch_set_attributes(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct tty_session_set_attributes_request request;
	if ((call->rights & CAP_WRITE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	memcpy(&request, data, sizeof(request));
	if ((unsigned)request.action > TTY_ATTRIBUTES_FLUSH || !tty_attributes_valid(&request.attributes))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	if (!transition_lock_request(session)) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	session_lock(session);
	bool allowed = exclusive_access(session, call);
	session_unlock(session);

	if (!allowed) {
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	}

	bool paused = request.action == TTY_ATTRIBUTES_FLUSH;
	if (paused && !pause_and_discard_input(session)) {
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	}

	if (terminal_set_preedit_enabled(session->terminal_cap, (request.attributes.local_flags & TTY_LOCAL_ECHO) != 0u) !=
			SYSCALL_STATUS_OK) {
		if (paused) {
			session_lock(session);
			session->input_paused = false;
			session_unlock(session);

			(void)notify_input_worker(session);
		}
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	}
	session_lock(session);

	reject_pending_reads(session);

	if (paused) discard_input(session);

	session->attributes = request.attributes;
	tty_input_reconfigure(&session->input, &session->attributes);
	session->attribute_generation++;
	if (paused) session->input_paused = false;
	session_unlock(session);

	bool notified = !paused || notify_input_worker(session);
	transition_unlock(session);

	return reply(call, NULL, 0u, notified ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED);
}

static bool dispatch_flush(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct tty_session_flush_request request;
	if ((call->rights & CAP_WRITE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	memcpy(&request, data, sizeof(request));
	if (request.queues == 0u || (request.queues & ~(TTY_FLUSH_INPUT | TTY_FLUSH_OUTPUT)) != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	if (!transition_lock_request(session)) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	session_lock(session);
	bool allowed = exclusive_access(session, call);
	session_unlock(session);

	if (!allowed) {
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	}

	if ((request.queues & TTY_FLUSH_INPUT) != 0u) {
		if (!pause_and_discard_input(session)) {
			transition_unlock(session);
			return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
		}

		session_lock(session);
		reject_pending_reads(session);
		discard_input(session);
		session->input_paused = false;
		session_unlock(session);

		if (!notify_input_worker(session)) {
			transition_unlock(session);
			return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
		}
	}

	transition_unlock(session);
	return reply(call, NULL, 0u, SYSCALL_STATUS_OK);
}

static bool restore_exclusive(struct tty_session* session, uint64_t object) {
	session_lock(session);
	bool current = session->exclusive_object == object && object != 0u;
	session_unlock(session);

	if (!current) return true;
	if (!pause_and_discard_input(session)) return false;
	if (terminal_set_preedit_enabled(session->terminal_cap,
				(session->saved_attributes.local_flags & TTY_LOCAL_ECHO) != 0u) != SYSCALL_STATUS_OK)
		return false;

	session_lock(session);
	reject_pending_reads(session);
	discard_input(session);

	cap_id_t process = session->exclusive_process_cap;
	session->attributes = session->saved_attributes;
	session->attribute_generation++;
	session->exclusive_pid = PROCESS_PID_INVALID;
	session->exclusive_process_cap = CAP_ID_INVALID;
	session->exclusive_lease = CAP_ID_INVALID;
	session->exclusive_object = 0u;
	session->input_paused = false;
	session_unlock(session);

	bool unpublished = cap_unpublish(session->endpoint, object) == SYSCALL_STATUS_OK;
	bool released = drop_process_capability(process);
	bool notified = notify_input_worker(session);
	return unpublished && released && notified;
}

static void exclusive_monitor(const struct exclusive_monitor_argument* argument) {
	struct tty_session* session = argument->session;

	for (;;) {
		struct process_info_response info;
		syscall_status_t status = process_get_info(argument->process, &info);
		if (status != SYSCALL_STATUS_OK || info.thread_count == 0u) break;
		status = cap_revoke_if_unused(argument->anchor);
		if (status == SYSCALL_STATUS_OK || status == SYSCALL_STATUS_BAD_ARGUMENT) break;
		if (status != SYSCALL_STATUS_UNAVAILABLE) fail_session(session, "exclusive lease check failed");

		if (sleep_ms(TTY_SESSION_PROCESS_POLL_DELAY_MS) != SYSCALL_STATUS_OK)
			fail_session(session, "exclusive owner monitor delay failed");
	}

	transition_lock(session);
	bool restored = restore_exclusive(session, argument->object);
	transition_unlock(session);

	if (!restored) fail_session(session, "exclusive owner restoration failed");
	thread_exit(0u);
}

static bool dispatch_acquire_exclusive(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct tty_session_acquire_exclusive_request request;
	struct tty_session_acquire_exclusive_response response = {0};
	struct process_info_response info;
	bool valid = false;

	if ((call->rights & CAP_EXEC) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(request) || call->response_capacity < sizeof(response))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	memcpy(&request, data, sizeof(request));
	if (request.process_cap == CAP_ID_INVALID ||
			process_validate_delegated_capability(session->self_cap,
					request.process_cap,
					CAP_CALL | CAP_READ,
					call->caller,
					CAP_ID_INVALID,
					&valid) != SYSCALL_STATUS_OK ||
			!valid || process_get_info(request.process_cap, &info) != SYSCALL_STATUS_OK || info.pid != call->caller ||
			info.thread_count == 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);

	if (!transition_lock_request(session)) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	session_lock(session);
	bool available = session->exclusive_pid == PROCESS_PID_INVALID && session->next_object != UINT64_MAX;
	session_unlock(session);

	if (!available || !pause_and_discard_input(session)) {
		transition_unlock(session);
		return reply(call, NULL, 0u, available ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_UNAVAILABLE);
	}

	uint64_t object = session->next_object++;
	cap_id_t anchor = CAP_ID_INVALID;
	syscall_status_t status = cap_publish(session->endpoint,
			object,
			session->session_pid,
			TTY_SESSION_LEASE_RIGHTS | CAP_DELEGATE | CAP_REVOKE,
			CAP_ID_INVALID,
			&anchor);
	if (status == SYSCALL_STATUS_OK)
		status = cap_delegate(anchor, call->caller, TTY_SESSION_LEASE_RIGHTS, &response.lease);
	if (status != SYSCALL_STATUS_OK) {
		if (anchor != CAP_ID_INVALID) (void)cap_unpublish(session->endpoint, object);

		session_lock(session);
		session->input_paused = false;
		session_unlock(session);

		(void)notify_input_worker(session);
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	}

	session_lock(session);
	reject_pending_reads(session);
	discard_input(session);
	session->saved_attributes = session->attributes;
	session->foreground_interrupt_pending = false;
	session->exclusive_pid = call->caller;
	session->exclusive_process_cap = request.process_cap;
	session->exclusive_lease = anchor;
	session->exclusive_object = object;
	session->input_paused = false;
	session_unlock(session);

	struct exclusive_monitor_argument monitor = {session, object, request.process_cap, anchor};
	status = process_spawn_detached_thread(
			session->self_cap, (uintptr_t)exclusive_monitor, &monitor, sizeof(monitor), NULL, 0u);
	if (status != SYSCALL_STATUS_OK || !notify_input_worker(session)) {
		bool restored = restore_exclusive(session, object);
		transition_unlock(session);
		if (!restored) fail_session(session, "exclusive acquisition cleanup failed");
		return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	}

	bool delivered = reply(call, &response, sizeof(response), SYSCALL_STATUS_OK);
	bool restored = delivered || restore_exclusive(session, object);
	transition_unlock(session);

	if (!restored) fail_session(session, "exclusive delivery cleanup failed");
	return true;
}

static bool dispatch_release_exclusive(struct tty_session* session, const struct cap_request* call) {
	if ((call->rights & CAP_DESTROY) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_release_exclusive_request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	if (!transition_lock_request(session)) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	session_lock(session);

	bool allowed = session->exclusive_pid == call->caller && session->exclusive_object == call->object_id;
	session_unlock(session);

	bool restored = allowed && restore_exclusive(session, call->object_id);
	transition_unlock(session);
	if (allowed && !restored) fail_session(session, "exclusive release cleanup failed");

	return reply(call, NULL, 0u, restored ? SYSCALL_STATUS_OK : SYSCALL_STATUS_DENIED);
}

/* Select a prepared child before it starts running. */
static bool dispatch_begin_foreground(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct tty_session_begin_foreground_request request;

	if ((call->rights & CAP_MANAGE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	memcpy(&request, data, sizeof(request));
	if (request.process_id == PROCESS_PID_INVALID) return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	if (!transition_lock_request(session)) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	session_lock(session);
	if (session->foreground_pid != PROCESS_PID_INVALID || request.process_id == call->caller) {
		session_unlock(session);
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	}
	session_unlock(session);
	if (!pause_and_discard_input(session)) {
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	}

	session_lock(session);
	reject_pending_reads(session);
	discard_input(session);
	session->foreground_pid = request.process_id;
	session->foreground_interrupt_pending = false;
	session->input_paused = false;
	session_unlock(session);
	if (!notify_input_worker(session)) {
		transition_unlock(session);
		return false;
	}
	transition_unlock(session);
	return reply(call, NULL, 0u, SYSCALL_STATUS_OK);
}

/* Install the process-control capability after the selected child starts. */
static bool dispatch_attach_foreground(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct tty_session_attach_foreground_request request;
	struct process_info_response info;
	struct foreground_monitor_argument monitor;
	bool interrupt_pending = false;

	if ((call->rights & CAP_MANAGE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	memcpy(&request, data, sizeof(request));
	if (request.process_cap == CAP_ID_INVALID || request.process_id == PROCESS_PID_INVALID ||
			process_get_info(request.process_cap, &info) != SYSCALL_STATUS_OK || info.pid != request.process_id)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	if (!transition_lock_request(session)) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	session_lock(session);
	if (session->foreground_process_cap != CAP_ID_INVALID || request.process_id != session->foreground_pid ||
			request.process_id == call->caller) {
		session_unlock(session);
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	}
	session->foreground_process_cap = request.process_cap;
	monitor = (struct foreground_monitor_argument){
		.session = session,
		.process_id = request.process_id,
		.process_cap = request.process_cap,
	};
	if (process_spawn_detached_thread(session->self_cap,
				(uintptr_t)foreground_monitor,
				&monitor,
				sizeof(monitor),
				"tty foreground monitor",
				sizeof("tty foreground monitor")) != SYSCALL_STATUS_OK) {
		session->foreground_process_cap = CAP_ID_INVALID;
		session_unlock(session);
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	}
	{
		interrupt_pending = session->foreground_interrupt_pending && session->busy_process_cap == CAP_ID_INVALID;
		if (interrupt_pending) {
			session->busy_process_cap = request.process_cap;
			session->foreground_interrupt_pending = false;
		}
	}
	session_unlock(session);
	transition_unlock(session);
	bool success = reply(call, NULL, 0u, SYSCALL_STATUS_OK);
	if (success && interrupt_pending) {
		syscall_status_t status = interrupt_process(request.process_cap);
		if (status != SYSCALL_STATUS_OK && status != SYSCALL_STATUS_UNAVAILABLE &&
				status != SYSCALL_STATUS_BAD_ARGUMENT)
			printf("tty session: foreground interrupt failed: %u\n", (unsigned)status);
		finish_process_interrupt(session, request.process_cap);
	}
	return success;
}

/* Return foreground ownership to the controlling shell. */
static bool dispatch_restore_foreground(struct tty_session* session, const struct cap_request* call) {
	cap_id_t process_cap = CAP_ID_INVALID;

	if ((call->rights & CAP_MANAGE) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size != sizeof(struct tty_session_restore_foreground_request) || call->response_capacity != 0u)
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	if (!transition_lock_request(session)) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	if (!pause_and_discard_input(session)) {
		transition_unlock(session);
		return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	}

	session_lock(session);
	reject_pending_reads(session);
	discard_input(session);
	process_cap = session->foreground_process_cap;
	session->foreground_process_cap = CAP_ID_INVALID;
	session->foreground_pid = PROCESS_PID_INVALID;
	session->foreground_interrupt_pending = false;
	if (session->busy_process_cap == process_cap) {
		session->retired_process_cap = process_cap;
		process_cap = CAP_ID_INVALID;
	}
	session->input_paused = false;
	session_unlock(session);
	if (!drop_process_capability(process_cap)) printf("tty session: foreground process capability drop failed\n");
	if (!notify_input_worker(session)) {
		transition_unlock(session);
		return false;
	}
	transition_unlock(session);
	return reply(call, NULL, 0u, SYSCALL_STATUS_OK);
}

/* Decode and dispatch one request to the session object. */
static bool dispatch_request(struct tty_session* session, const struct cap_request* call, const void* data) {
	struct tty_session_request_header header;

	if (call == NULL) return false;
	if (session == NULL || data == NULL || call->request_size < sizeof(header))
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	if ((call->rights & CAP_CALL) == 0u) return reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);

	session_lock(session);
	bool known = call->object_id == TTY_SESSION_SERVICE_OBJECT_ID ||
	             (session->exclusive_object != 0u && call->object_id == session->exclusive_object);
	bool allowed = known && exclusive_access(session, call);
	session_unlock(session);

	if (!allowed) return reply(call, NULL, 0u, known ? SYSCALL_STATUS_UNAVAILABLE : SYSCALL_STATUS_DENIED);

	memcpy(&header, data, sizeof(header));

	switch ((uint32_t)header.op) {
	case STREAM_OP_READ:
		return dispatch_read(session, call, data);
	case STREAM_OP_WRITE:
		return dispatch_write(session, call, data);
	case TTY_SESSION_OP_GET_INFO:
		return dispatch_get_info(session, call);
	case TTY_SESSION_OP_GET_CURSOR:
		return dispatch_get_cursor(session, call);
	case TTY_SESSION_OP_GET_SELECTION:
		return dispatch_get_selection(session, call);
	case TTY_SESSION_OP_GET_CLIPBOARD:
		return dispatch_get_clipboard(session, call);
	case TTY_SESSION_OP_SET_CLIPBOARD:
		return dispatch_set_clipboard(session, call, data);
	case TTY_SESSION_OP_BEGIN_FOREGROUND:
		return dispatch_begin_foreground(session, call, data);
	case TTY_SESSION_OP_ATTACH_FOREGROUND:
		return dispatch_attach_foreground(session, call, data);
	case TTY_SESSION_OP_RESTORE_FOREGROUND:
		return dispatch_restore_foreground(session, call);
	case TTY_SESSION_OP_SET_SELECTION:
		return dispatch_set_selection(session, call, data);
	case TTY_SESSION_OP_CLEAR_SELECTION:
		return dispatch_clear_selection(session, call);
	case TTY_SESSION_OP_COPY_SELECTION:
		return dispatch_copy_selection(session, call);
	case TTY_SESSION_OP_GET_ATTRIBUTES:
		return dispatch_get_attributes(session, call);
	case TTY_SESSION_OP_SET_ATTRIBUTES:
		return dispatch_set_attributes(session, call, data);
	case TTY_SESSION_OP_FLUSH:
		return dispatch_flush(session, call, data);
	case TTY_SESSION_OP_ACQUIRE_EXCLUSIVE:
		return dispatch_acquire_exclusive(session, call, data);
	case TTY_SESSION_OP_RELEASE_EXCLUSIVE:
		return dispatch_release_exclusive(session, call);
	default:
		return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	}
}

/* Keep the request loop available for callbacks while a transition checkpoints input. */
union transition_data {
	struct tty_session_begin_foreground_request begin;
	struct tty_session_attach_foreground_request attach;
	struct tty_session_restore_foreground_request restore;
	struct tty_session_set_attributes_request attributes;
	struct tty_session_flush_request flush;
	struct tty_session_acquire_exclusive_request acquire;
	struct tty_session_release_exclusive_request release;
};

struct transition_request {
	struct tty_session* session;
	struct cap_request call;
	union transition_data data;
};

static void transition_request_thread(void* opaque) {
	struct transition_request* request = opaque;
	bool success = dispatch_request(request->session, &request->call, &request->data);
	__atomic_clear(&request->session->transition_request_busy, __ATOMIC_RELEASE);
	if (!success) fail_session(request->session, "transition reply failed");
	thread_exit(0u);
}

static bool dispatch_incoming(struct tty_session* session, const struct cap_request* call, const void* data) {
	if (call->request_size < sizeof(struct tty_session_request_header) || data == NULL)
		return dispatch_request(session, call, data);
	struct tty_session_request_header header;
	memcpy(&header, data, sizeof(header));
	switch ((uint32_t)header.op) {
	case TTY_SESSION_OP_BEGIN_FOREGROUND:
	case TTY_SESSION_OP_ATTACH_FOREGROUND:
	case TTY_SESSION_OP_RESTORE_FOREGROUND:
	case TTY_SESSION_OP_SET_ATTRIBUTES:
	case TTY_SESSION_OP_FLUSH:
	case TTY_SESSION_OP_ACQUIRE_EXCLUSIVE:
	case TTY_SESSION_OP_RELEASE_EXCLUSIVE:
		break;
	default:
		return dispatch_request(session, call, data);
	}
	if (call->request_size > sizeof(union transition_data)) return reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	while (__atomic_test_and_set(&session->transition_request_busy, __ATOMIC_ACQUIRE)) {
		session_lock(session);
		bool paused = session->input_paused;
		session_unlock(session);
		if (paused) return reply(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	}
	struct transition_request request = {.session = session, .call = *call};
	memcpy(&request.data, data, call->request_size);
	syscall_status_t status = process_spawn_detached_thread(session->self_cap,
			(uintptr_t)transition_request_thread,
			&request,
			sizeof(request),
			"tty transition",
			sizeof("tty transition"));
	if (status == SYSCALL_STATUS_OK) return true;
	__atomic_clear(&session->transition_request_busy, __ATOMIC_RELEASE);
	return reply(call, NULL, 0u, SYSCALL_STATUS_FAILED);
}

/* Create and advertise the public session capability. */
static bool advertise_session(struct tty_session* session, process_id_t pid) {
	const struct registry_service_selector selector = {
		.namespace_path = TTY_SESSION_NAMESPACE,
		.protocol = TTY_SESSION_PROTOCOL_NAME,
		.major = TTY_SESSION_PROTOCOL_VERSION_MAJOR,
		.minor = TTY_SESSION_PROTOCOL_VERSION_MINOR,
		.service = TTY_SESSION_SERVICE_NAME,
	};
	struct registry_call_result result;

	if (channel_create(&session->endpoint, &session->activity_cap) != SYSCALL_STATUS_OK) return false;
	if (cap_publish(session->endpoint,
				TTY_SESSION_SERVICE_OBJECT_ID,
				pid,
				TTY_SESSION_CONTROL_RIGHTS | CAP_EXEC,
				CAP_ID_INVALID,
				&session->service_cap) != SYSCALL_STATUS_OK)
		return false;
	result = registry_advertise_with_rights(
			&selector, session->service_cap, TTY_SESSION_CONTROL_RIGHTS | CAP_EXEC, TTY_SESSION_CLIENT_RIGHTS);
	return result.transport_status == SYSCALL_STATUS_OK && result.status == REGISTRY_STATUS_OK;
}

int tty_session_run(void) {
	static uint8_t request_data[CAP_MAX_REQUEST_SIZE];
	struct tty_session session = {
		.self_cap = CAP_ID_INVALID,
		.terminal_cap = CAP_ID_INVALID,
		.endpoint = CHANNEL_ID_INVALID,
		.activity_cap = CAP_ID_INVALID,
		.input_wakeup_cap = CAP_ID_INVALID,
		.service_cap = CAP_ID_INVALID,
		.session_pid = PROCESS_PID_INVALID,
		.foreground_pid = PROCESS_PID_INVALID,
		.foreground_process_cap = CAP_ID_INVALID,
		.retired_process_cap = CAP_ID_INVALID,
		.busy_process_cap = CAP_ID_INVALID,
		.input_epoch = 1u,
		.attribute_generation = 1u,
		.next_object = TTY_SESSION_SERVICE_OBJECT_ID + 1u,
	};
	struct self_info self;
	cap_id_t input_thread_cap = CAP_ID_INVALID;
	cap_id_t timer_thread_cap = CAP_ID_INVALID;
	tty_attributes_default(&session.attributes);

	display_get_standard_streams(&session.terminal_cap, NULL, NULL);
	if (session.terminal_cap == CAP_ID_INVALID || process_self_info(&self) != SYSCALL_STATUS_OK ||
			self.pid == PROCESS_PID_INVALID || self.self_cap == CAP_ID_INVALID) {
		printf("tty session: initialization failed\n");
		return 1;
	}
	session.self_cap = self.self_cap;
	session.session_pid = self.pid;
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (signal_create(&session.input_wakeup_cap) != SYSCALL_STATUS_OK ||
			terminal_discard_input(session.terminal_cap) != SYSCALL_STATUS_OK ||
			terminal_set_preedit_enabled(session.terminal_cap,
					(session.attributes.local_flags & TTY_LOCAL_ECHO) != 0u) != SYSCALL_STATUS_OK ||
			!advertise_session(&session, self.pid)) {
		printf("tty session: advertisement failed\n");
		return 1;
	}
	struct tty_session* argument = &session;
	if (process_spawn_thread(
				session.self_cap, (uintptr_t)input_thread, &argument, sizeof(argument), NULL, 0u, &input_thread_cap) !=
					SYSCALL_STATUS_OK ||
			thread_detach(input_thread_cap) != SYSCALL_STATUS_OK ||
			process_spawn_thread(session.self_cap,
					(uintptr_t)read_timer_thread,
					&argument,
					sizeof(argument),
					NULL,
					0u,
					&timer_thread_cap) != SYSCALL_STATUS_OK ||
			thread_detach(timer_thread_cap) != SYSCALL_STATUS_OK) {
		printf("tty session: input thread startup failed\n");
		return 1;
	}

	for (;;) {
		bool received;
		syscall_status_t status;
		do {
			struct cap_request call;
			received = false;
			status = channel_recv(session.endpoint, &call, request_data, sizeof(request_data), &received);
			if (status != SYSCALL_STATUS_OK || (received && !dispatch_incoming(&session, &call, request_data)))
				return 1;
		} while (received);
		do {
			struct channel_event event;
			status = channel_event_recv(session.endpoint, &event, &received);
			if (status != SYSCALL_STATUS_OK) return 1;
		} while (received);
		struct signal_message activity;
		if (signal_wait(session.activity_cap, &activity) != SYSCALL_STATUS_OK) return 1;
	}
}
