#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <base/channel.h>
#include <base/process.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/signal.h>
#include <system/thread.h>
#include <system/time.h>
#include <runtime/stream.h>

#define OUTPUT_STREAM_OBJECT_ID 1u

struct output_sink {
	cap_id_t capability;
	process_id_t terminal_pid;
	process_id_t tty_pid;
	size_t references;
	bool retired;
};

static channel_id_t output_stream_endpoint = CHANNEL_ID_INVALID;
static cap_id_t output_stream_activity = CAP_ID_INVALID;
static cap_id_t output_stream_serial = CAP_ID_INVALID;
static uint8_t output_stream_request[CAP_MAX_REQUEST_SIZE];
static struct output_sink* current_sink;
static size_t retired_sinks;
static bool sink_locked;

static void sink_lock(void) {
	while (__atomic_test_and_set(&sink_locked, __ATOMIC_ACQUIRE)) __asm__ volatile("" ::: "memory");
}

static void sink_unlock(void) {
	__atomic_clear(&sink_locked, __ATOMIC_RELEASE);
}

static void destroy_sink(struct output_sink* sink) {
	if (sink == NULL) return;
	(void)cap_drop(sink->capability);
	free(sink);
}

syscall_status_t output_stream_set_sink(cap_id_t capability, process_id_t terminal_pid, process_id_t tty_pid) {
	struct output_sink* replacement = NULL;
	if (capability != CAP_ID_INVALID) {
		if (terminal_pid == PROCESS_PID_INVALID) return SYSCALL_STATUS_BAD_ARGUMENT;

		replacement = calloc(1u, sizeof(*replacement));
		if (replacement == NULL) return SYSCALL_STATUS_FAILED;
		*replacement = (struct output_sink){.capability = capability, .terminal_pid = terminal_pid, .tty_pid = tty_pid};
	}

	sink_lock();
	struct output_sink* previous = current_sink;
	current_sink = replacement;

	bool destroy_previous = previous != NULL && previous->references == 0u;
	if (previous != NULL) {
		previous->retired = true;
		if (!destroy_previous) retired_sinks++;
	}
	sink_unlock();

	if (destroy_previous) destroy_sink(previous);
	return SYSCALL_STATUS_OK;
}

syscall_status_t output_stream_wait_retired(void) {
	for (;;) {
		sink_lock();
		bool drained = retired_sinks == 0u;
		sink_unlock();
		if (drained) return SYSCALL_STATUS_OK;

		syscall_status_t status = sleep_ms(1u);
		if (status != SYSCALL_STATUS_OK) return status;
	}
}

static struct output_sink* acquire_sink(process_id_t caller) {
	sink_lock();
	struct output_sink* sink = current_sink;
	if (sink != NULL && caller != sink->terminal_pid && caller != sink->tty_pid) sink->references++;
	else sink = NULL;
	sink_unlock();
	return sink;
}

static void release_sink(struct output_sink* sink) {
	if (sink == NULL) return;
	sink_lock();
	sink->references--;
	bool destroy = sink->retired && sink->references == 0u;
	sink_unlock();

	if (destroy) {
		destroy_sink(sink);
		sink_lock();
		retired_sinks--;
		sink_unlock();
	}
}

static void output_stream_drop_self_info(struct self_info* self) {
	if (self == NULL) return;
	if (self->self_cap != CAP_ID_INVALID) (void)cap_drop(self->self_cap);
	if (self->address_space_cap != CAP_ID_INVALID) (void)cap_drop(self->address_space_cap);
	if (self->main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self->main_thread_cap);
	if (self->domain_cap != CAP_ID_INVALID) (void)cap_drop(self->domain_cap);
}

static bool output_stream_reply(
		const struct cap_request* call, const void* response, size_t response_size, syscall_status_t status) {
	if (status != SYSCALL_STATUS_OK && status != SYSCALL_STATUS_BAD_ARGUMENT && status != SYSCALL_STATUS_DENIED &&
			status != SYSCALL_STATUS_FAILED && status != SYSCALL_STATUS_UNAVAILABLE)
		status = SYSCALL_STATUS_FAILED;
	return channel_reply(call->call_id, response, response_size, status) == SYSCALL_STATUS_OK;
}

static bool output_stream_dispatch(const struct cap_request* call, const void* data) {
	struct stream_request_header header;
	struct stream_write_request request;
	struct stream_write_response response;
	syscall_status_t status;

	if (call->object_id != OUTPUT_STREAM_OBJECT_ID || data == NULL || call->request_size < sizeof(header)) {
		return output_stream_reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	}
	if ((call->rights & CAP_CALL) == 0u) return output_stream_reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);

	memcpy(&header, data, sizeof(header));

	if (header.op == STREAM_OP_READ) {
		status = (call->rights & CAP_READ) == 0u ? SYSCALL_STATUS_DENIED : SYSCALL_STATUS_UNAVAILABLE;
		return output_stream_reply(call, NULL, 0u, status);
	}
	if (header.op != STREAM_OP_WRITE) return output_stream_reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	if ((call->rights & CAP_WRITE) == 0u) return output_stream_reply(call, NULL, 0u, SYSCALL_STATUS_DENIED);
	if (call->request_size < sizeof(request) || call->response_capacity < sizeof(response))
		return output_stream_reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);

	memcpy(&request, data, sizeof(request));

	if (request.reserved != 0u || request.size > CAP_MAX_REQUEST_SIZE - sizeof(request) ||
			call->request_size != sizeof(request) + (size_t)request.size)
		return output_stream_reply(call, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
	response.size = 0u;
	if (request.size != 0u) {
		struct output_sink* sink = acquire_sink(call->caller);
		if (sink != NULL) {
			size_t written = 0u;
			status = stream_write(sink->capability, (const uint8_t*)data + sizeof(request), request.size, &written);
			release_sink(sink);
			if (status != SYSCALL_STATUS_OK) return output_stream_reply(call, NULL, 0u, status);
			response.size = written;
		}
		else {
			syscall_result_t result = cap_call_syscall(
					output_stream_serial, (const uint8_t*)data + sizeof(request), (size_t)request.size, NULL, 0u);
			if (result.status != SYSCALL_STATUS_OK) return output_stream_reply(call, NULL, 0u, result.status);
			response.size = request.size;
		}
	}
	return output_stream_reply(call, &response, sizeof(response), SYSCALL_STATUS_OK);
}

static void output_stream_server(void* unused) {
	(void)unused;
	for (;;) {
		struct cap_request call;
		bool received;
		syscall_status_t status;

		do {
			received = false;
			status = channel_recv(
					output_stream_endpoint, &call, output_stream_request, sizeof(output_stream_request), &received);
			if (status != SYSCALL_STATUS_OK) process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
			if (received) (void)output_stream_dispatch(&call, output_stream_request);
		} while (received);

		do {
			struct channel_event event;
			status = channel_event_recv(output_stream_endpoint, &event, &received);
			if (status != SYSCALL_STATUS_OK) process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		} while (received);

		struct signal_message activity;
		if (signal_wait(output_stream_activity, &activity) != SYSCALL_STATUS_OK)
			process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	}
}

syscall_status_t output_stream_create(cap_id_t serial_cap, cap_id_t* out_stream_cap) {
	struct self_info self = {
		.self_cap = CAP_ID_INVALID,
		.address_space_cap = CAP_ID_INVALID,
		.main_thread_cap = CAP_ID_INVALID,
	};
	cap_id_t stream_cap = CAP_ID_INVALID;
	cap_id_t thread_cap = CAP_ID_INVALID;
	syscall_status_t status;

	if (serial_cap == CAP_ID_INVALID || out_stream_cap == NULL || output_stream_endpoint != CHANNEL_ID_INVALID)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_stream_cap = CAP_ID_INVALID;

	status = process_self_info(&self);
	if (status != SYSCALL_STATUS_OK) return status;

	status = channel_create(&output_stream_endpoint, &output_stream_activity);
	if (status == SYSCALL_STATUS_OK) {
		output_stream_serial = serial_cap;
		status = cap_publish(output_stream_endpoint,
				OUTPUT_STREAM_OBJECT_ID,
				self.pid,
				CAP_CALL | CAP_WRITE | CAP_REVOKE | CAP_DELEGATE,
				CAP_ID_INVALID,
				&stream_cap);
	}

	if (status == SYSCALL_STATUS_OK) {
		status = process_spawn_thread(self.self_cap,
				(uintptr_t)output_stream_server,
				NULL,
				0u,
				"init/output-stream",
				sizeof("init/output-stream"),
				&thread_cap);
	}

	if (status == SYSCALL_STATUS_OK) status = thread_detach(thread_cap);
	if (thread_cap != CAP_ID_INVALID) {
		syscall_status_t drop_status = cap_drop(thread_cap);
		if (status == SYSCALL_STATUS_OK && drop_status != SYSCALL_STATUS_OK) status = drop_status;
	}

	output_stream_drop_self_info(&self);
	if (status == SYSCALL_STATUS_OK) {
		*out_stream_cap = stream_cap;
		return SYSCALL_STATUS_OK;
	}

	if (stream_cap != CAP_ID_INVALID) (void)cap_drop(stream_cap);
	if (output_stream_endpoint != CHANNEL_ID_INVALID) (void)channel_destroy(output_stream_endpoint);
	output_stream_endpoint = CHANNEL_ID_INVALID;
	output_stream_activity = CAP_ID_INVALID;
	output_stream_serial = CAP_ID_INVALID;
	return status;
}
