#include "server.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <base/cap.h>
#include <base/channel.h>
#include <base/process.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/signal.h>
#include <system/thread.h>
#include <system/trace.h>
#include <runtime/stream.h>

#include <terminal/protocol.h>

#include "bootstrap.h"
#include "input.h"
#include "stream_access.h"
#include "terminal.h"

TRACE_LABEL(trace_terminal_write, "terminal/write");

static bool reply_request(
		const struct cap_request* call, const void* response, size_t response_size, syscall_status_t status) {
	return channel_reply(call->call_id, response, response_size, status) == SYSCALL_STATUS_OK;
}

struct terminal_server {
	cap_id_t self_cap;
	cap_id_t discard_thread_cap;
	bool discard_busy;
};

struct discard_request {
	struct terminal_server* server;
	struct terminal_input* input;
	cap_call_id_t call_id;
};

static void discard_thread(void* opaque) {
	struct discard_request* request = opaque;
	syscall_status_t status = terminal_input_discard(request->input) ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED;
	__atomic_clear(&request->server->discard_busy, __ATOMIC_RELEASE);
	(void)channel_reply(request->call_id, NULL, 0u, status);
	thread_exit(0u);
}

static bool dispatch_discard(
		struct terminal_server* server, struct terminal_input* input, const struct cap_request* call) {
	if (__atomic_test_and_set(&server->discard_busy, __ATOMIC_ACQUIRE))
		return reply_request(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
	if (server->discard_thread_cap != CAP_ID_INVALID) {
		if (thread_join(server->discard_thread_cap, NULL) != SYSCALL_STATUS_OK) {
			__atomic_clear(&server->discard_busy, __ATOMIC_RELEASE);
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_FAILED);
		}
		(void)cap_drop(server->discard_thread_cap);
		server->discard_thread_cap = CAP_ID_INVALID;
	}
	struct discard_request request = {.server = server, .input = input, .call_id = call->call_id};
	syscall_status_t status = process_spawn_thread(server->self_cap,
			(uintptr_t)discard_thread,
			&request,
			sizeof(request),
			"terminal input discard",
			sizeof("terminal input discard"),
			&server->discard_thread_cap);
	if (status == SYSCALL_STATUS_OK) return true;
	__atomic_clear(&server->discard_busy, __ATOMIC_RELEASE);
	return reply_request(call, NULL, 0u, SYSCALL_STATUS_FAILED);
}

static bool dispatch_request(struct terminal_server* server, struct terminal* terminal, struct terminal_input* input,
		const struct cap_request* call, const uint8_t* data) {
	struct stream_request_header header;
	struct stream_write_request request;
	struct stream_write_response response;
	size_t written;
	bool complete;

	if (terminal == NULL || call->object_id != TERMINAL_SERVICE_OBJECT_ID || data == NULL ||
			call->request_size < sizeof(header))
		return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	if ((call->rights & CAP_CALL) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	memcpy(&header, data, sizeof(header));
	if (header.op == TERMINAL_OP_GET_INFO) {
		struct terminal_get_info_response info;
		size_t columns;
		size_t rows;
		if ((call->rights & CAP_READ) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(struct terminal_get_info_request) || call->response_capacity < sizeof(info) ||
				!terminal_get_dimensions(terminal, &columns, &rows))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		info = (struct terminal_get_info_response){.columns = columns, .rows = rows};
		return reply_request(call, &info, sizeof(info), SYSCALL_STATUS_OK);
	}
	if (header.op == TERMINAL_OP_GET_CURSOR) {
		struct terminal_get_cursor_response cursor;
		size_t column;
		size_t row;
		uint64_t line;
		if ((call->rights & CAP_READ) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(struct terminal_get_cursor_request) ||
				call->response_capacity < sizeof(cursor) ||
				!terminal_get_cursor_position(terminal, &column, &row, &line))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		cursor = (struct terminal_get_cursor_response){.column = column, .row = row, .line = line};
		return reply_request(call, &cursor, sizeof(cursor), SYSCALL_STATUS_OK);
	}
	if (header.op == TERMINAL_OP_GET_SELECTION) {
		struct terminal_get_selection_response selection;
		if ((call->rights & CAP_READ) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(struct terminal_get_selection_request) ||
				call->response_capacity < sizeof(selection))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		if (!terminal_selection_get(terminal, &selection))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_UNAVAILABLE);
		return reply_request(call, &selection, sizeof(selection), SYSCALL_STATUS_OK);
	}
	if (header.op == TERMINAL_OP_SET_SELECTION) {
		struct terminal_set_selection_request selection;
		if ((call->rights & CAP_WRITE) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(selection)) return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		memcpy(&selection, data, sizeof(selection));
		if (selection.anchor.line == 0u || selection.focus.line == 0u ||
				(selection.anchor.line == selection.focus.line && selection.anchor.column == selection.focus.column) ||
				!terminal_selection_set(terminal, selection.anchor, selection.focus))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		return reply_request(call, NULL, 0u, SYSCALL_STATUS_OK);
	}
	if (header.op == TERMINAL_OP_CLEAR_SELECTION) {
		if ((call->rights & CAP_WRITE) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(struct terminal_clear_selection_request))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		return reply_request(
				call, NULL, 0u, terminal_selection_clear(terminal) ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED);
	}
	if (header.op == TERMINAL_OP_GET_CLIPBOARD) {
		uint8_t response_data[CAP_MAX_RESPONSE_SIZE];
		struct terminal_get_clipboard_response* clipboard = (void*)response_data;
		size_t clipboard_size;
		size_t response_size;

		if ((call->rights & CAP_READ) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(struct terminal_get_clipboard_request) ||
				!terminal_clipboard_get(
						terminal, clipboard->text, CAP_MAX_RESPONSE_SIZE - sizeof(*clipboard), &clipboard_size))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		response_size = sizeof(*clipboard) + clipboard_size;
		if (call->response_capacity < response_size) return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		clipboard->size = (uint32_t)clipboard_size;
		clipboard->reserved = 0u;
		return reply_request(call, clipboard, response_size, SYSCALL_STATUS_OK);
	}
	if (header.op == TERMINAL_OP_SET_CLIPBOARD) {
		struct terminal_set_clipboard_request clipboard;

		if ((call->rights & CAP_WRITE) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size < sizeof(clipboard)) return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		memcpy(&clipboard, data, sizeof(clipboard));
		if (clipboard.reserved != 0u || clipboard.size > TERMINAL_CLIPBOARD_CAPACITY ||
				call->request_size != sizeof(clipboard) + clipboard.size ||
				!terminal_clipboard_text_valid(data + sizeof(clipboard), clipboard.size))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		if (!terminal_clipboard_set(terminal, data + sizeof(clipboard), clipboard.size))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_FAILED);
		return reply_request(call, NULL, 0u, SYSCALL_STATUS_OK);
	}
	if (header.op == TERMINAL_OP_DISCARD_INPUT) {
		if ((call->rights & CAP_MANAGE) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(struct terminal_discard_input_request) || call->response_capacity != 0u)
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		return dispatch_discard(server, input, call);
	}
	if (header.op == TERMINAL_OP_COPY_SELECTION) {
		if ((call->rights & CAP_MANAGE) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(struct terminal_copy_selection_request))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		enum terminal_clipboard_copy_result result = terminal_clipboard_copy_selection(terminal);
		syscall_status_t status = result == TERMINAL_CLIPBOARD_COPY_OK            ? SYSCALL_STATUS_OK
		                          : result == TERMINAL_CLIPBOARD_COPY_UNAVAILABLE ? SYSCALL_STATUS_UNAVAILABLE
		                                                                          : SYSCALL_STATUS_FAILED;
		return reply_request(call, NULL, 0u, status);
	}
	if (header.op == TERMINAL_OP_SET_PREEDIT_ENABLED) {
		struct terminal_set_preedit_enabled_request request;
		if ((call->rights & CAP_MANAGE) == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		if (call->request_size != sizeof(request)) return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		memcpy(&request, data, sizeof(request));
		if (request.enabled > 1u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		return reply_request(call,
				NULL,
				0u,
				terminal_input_set_preedit_enabled(input, request.enabled != 0u) ? SYSCALL_STATUS_OK
				                                                                 : SYSCALL_STATUS_FAILED);
	}
	if (header.op == STREAM_OP_READ) {
		if (!terminal_stream_access(call->rights, CAP_READ))
			return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
		return terminal_input_read(input, call, data);
	}
	if (header.op != STREAM_OP_WRITE) return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	if (!terminal_stream_access(call->rights, CAP_WRITE)) return reply_request(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size < sizeof(request) || call->response_capacity < sizeof(response))
		return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	memcpy(&request, data, sizeof(request));
	if (request.reserved != 0u || request.size > CAP_MAX_REQUEST_SIZE - sizeof(request) ||
			call->request_size != sizeof(request) + (size_t)request.size)
		return reply_request(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	{
		TRACE_SCOPE(trace, &trace_terminal_write);
		complete = terminal_write(terminal, data + sizeof(request), (size_t)request.size, &written);
	}
	if (!complete && written == 0u) return reply_request(call, NULL, 0u, SYSCALL_STATUS_FAILED);
	response.size = written;
	return reply_request(call, &response, sizeof(response), SYSCALL_STATUS_OK);
}

int terminal_server_run(struct terminal* terminal, process_id_t init, cap_id_t ready) {
	static uint8_t request_data[CAP_MAX_REQUEST_SIZE];
	channel_id_t endpoint = CHANNEL_ID_INVALID;
	cap_id_t activity_cap = CAP_ID_INVALID;
	cap_id_t service_cap = CAP_ID_INVALID;
	struct self_info self = {0};
	struct terminal_server server = {.self_cap = CAP_ID_INVALID, .discard_thread_cap = CAP_ID_INVALID};
	bool ready_sent = false;
	struct terminal_input* input = NULL;
	int result = 1;

	if (terminal == NULL || (input = terminal_input_create(terminal)) == NULL) {
		printf("terminal: input allocation failed\n");
		goto cleanup;
	}
	if (!terminal_input_start(input)) {
		printf("terminal: input startup failed\n");
		goto cleanup;
	}
	if (process_self_info(&self) != SYSCALL_STATUS_OK || self.pid == PROCESS_PID_INVALID ||
			channel_create(&endpoint, &activity_cap) != SYSCALL_STATUS_OK ||
			!terminal_publish_ready(endpoint, self.pid, init, ready, &service_cap)) {
		printf("terminal: startup handshake failed\n");
		goto cleanup;
	}
	ready_sent = true;
	server.self_cap = self.self_cap;
	self.self_cap = CAP_ID_INVALID;
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	self = (struct self_info){0};
	for (;;) {
		bool received;
		syscall_status_t status;

		do {
			struct cap_request call;
			received = false;
			status = channel_recv(endpoint, &call, request_data, sizeof(request_data), &received);
			if (status != SYSCALL_STATUS_OK ||
					(received && !dispatch_request(&server, terminal, input, &call, request_data)))
				goto cleanup;
		} while (received);
		do {
			struct channel_event event;
			status = channel_event_recv(endpoint, &event, &received);
			if (status != SYSCALL_STATUS_OK) goto cleanup;
		} while (received);
		struct signal_message activity;
		if (signal_wait(activity_cap, &activity) != SYSCALL_STATUS_OK) goto cleanup;
	}

cleanup:
	if (!ready_sent) {
		struct signal_send_response response;
		(void)signal_send(ready, CAP_ID_INVALID, 0u, 0u, 0u, SIGNAL_SEND_FLAG_NONE, &response);
	}
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (server.discard_thread_cap != CAP_ID_INVALID) {
		(void)thread_cancel(server.discard_thread_cap);
		(void)thread_join(server.discard_thread_cap, NULL);
		(void)cap_drop(server.discard_thread_cap);
	}
	if (server.self_cap != CAP_ID_INVALID) (void)cap_drop(server.self_cap);
	if (endpoint != CHANNEL_ID_INVALID) (void)channel_destroy(endpoint);
	if (service_cap != CAP_ID_INVALID) (void)cap_drop(service_cap);
	terminal_input_destroy(input);
	return result;
}
