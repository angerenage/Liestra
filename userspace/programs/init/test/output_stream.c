#include "../src/output_stream.c"

#include <stdlib.h>
#include <string.h>

#include <criterion/criterion.h>

#define SERIAL_CAP 1u
#define TERMINAL_CAP 2u
#define TTY_CAP 3u
#define TERMINAL_PID 10u
#define TTY_PID 11u
#define CLIENT_PID 12u

static cap_id_t written_cap, dropped_cap;
static unsigned serial_writes;
static syscall_status_t write_status, reply_status;
static size_t reply_bytes;
static bool replace_during_write;
static struct output_sink* sink_to_release;
static unsigned sleep_count;

syscall_result_t cap_call_syscall(cap_id_t cap, const void* request, size_t size, void* response, size_t capacity) {
	(void)request;
	(void)size;
	(void)response;
	(void)capacity;
	cr_assert_eq(cap, SERIAL_CAP);
	serial_writes++;
	return (syscall_result_t){.status = SYSCALL_STATUS_OK};
}

syscall_status_t stream_write(cap_id_t cap, const void* data, size_t size, size_t* written) {
	(void)data;
	written_cap = cap;
	if (replace_during_write) {
		cr_assert_eq(output_stream_set_sink(TTY_CAP, TERMINAL_PID, TTY_PID), SYSCALL_STATUS_OK);
		cr_assert_neq(dropped_cap, cap);
	}
	*written = write_status == SYSCALL_STATUS_OK ? size : 0u;
	return write_status;
}

syscall_status_t cap_drop(cap_id_t cap) {
	dropped_cap = cap;
	return SYSCALL_STATUS_OK;
}

syscall_status_t sleep_ms(size_t milliseconds) {
	cr_assert_eq(milliseconds, 1u);
	cr_assert_not_null(sink_to_release);
	sleep_count++;
	release_sink(sink_to_release);
	sink_to_release = NULL;
	return SYSCALL_STATUS_OK;
}

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	reply_status = status;
	if (size != 0u) {
		cr_assert_eq(size, sizeof(struct stream_write_response));
		reply_bytes = ((const struct stream_write_response*)data)->size;
	}
	return SYSCALL_STATUS_OK;
}

_Noreturn void process_exit(uintptr_t code) {
	(void)code;
	abort();
}

syscall_status_t process_self_info(struct self_info* info) {
	(void)info;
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

syscall_status_t thread_detach(cap_id_t cap) {
	(void)cap;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t channel_create(channel_id_t* channel, cap_id_t* signal) {
	(void)channel;
	(void)signal;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t channel_destroy(channel_id_t channel) {
	(void)channel;
	return SYSCALL_STATUS_OK;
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

syscall_status_t signal_wait(cap_id_t cap, struct signal_message* out) {
	(void)cap;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t cap_publish(channel_id_t channel, uint64_t object, process_id_t target, cap_rights_t rights,
		cap_id_t parent, cap_id_t* out) {
	(void)channel;
	(void)object;
	(void)target;
	(void)rights;
	(void)parent;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

static void write_message(process_id_t caller) {
	uint8_t buffer[sizeof(struct stream_write_request) + 3u] = {0};
	struct stream_write_request* request = (void*)buffer;
	request->header.op = STREAM_OP_WRITE;
	request->size = 3u;
	memcpy(request->data, "log", 3u);
	struct cap_request call = {
		.caller = caller,
		.object_id = OUTPUT_STREAM_OBJECT_ID,
		.rights = CAP_CALL | CAP_WRITE,
		.request_size = sizeof(buffer),
		.response_capacity = sizeof(struct stream_write_response)
	};
	reply_status = (syscall_status_t)999u;
	(void)output_stream_dispatch(&call, request);
}

Test(init_output_stream, routes_existing_log_writers_to_terminal_then_tty) {
	output_stream_serial = SERIAL_CAP;
	write_message(CLIENT_PID);
	cr_assert_eq(serial_writes, 1u);
	cr_assert_eq(reply_bytes, 3u);
	cr_assert_eq(output_stream_set_sink(TERMINAL_CAP, TERMINAL_PID, PROCESS_PID_INVALID), SYSCALL_STATUS_OK);
	write_message(CLIENT_PID);
	cr_assert_eq(written_cap, TERMINAL_CAP);
	write_message(TERMINAL_PID);
	cr_assert_eq(serial_writes, 2u);
	cr_assert_eq(output_stream_set_sink(TTY_CAP, TERMINAL_PID, TTY_PID), SYSCALL_STATUS_OK);
	cr_assert_eq(dropped_cap, TERMINAL_CAP);
	write_status = SYSCALL_STATUS_UNAVAILABLE;
	write_message(CLIENT_PID);
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(serial_writes, 2u);
}

Test(init_output_stream, keeps_the_old_sink_alive_until_an_inflight_write_finishes) {
	output_stream_serial = SERIAL_CAP;
	cr_assert_eq(output_stream_set_sink(TERMINAL_CAP, TERMINAL_PID, PROCESS_PID_INVALID), SYSCALL_STATUS_OK);
	replace_during_write = true;
	write_message(CLIENT_PID);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(dropped_cap, TERMINAL_CAP);
}

Test(init_output_stream, drains_direct_terminal_writes_before_tty_becomes_ready) {
	cr_assert_eq(output_stream_set_sink(TERMINAL_CAP, TERMINAL_PID, PROCESS_PID_INVALID), SYSCALL_STATUS_OK);
	sink_to_release = acquire_sink(CLIENT_PID);
	cr_assert_not_null(sink_to_release);
	cr_assert_eq(output_stream_set_sink(TTY_CAP, TERMINAL_PID, TTY_PID), SYSCALL_STATUS_OK);
	cr_assert_neq(dropped_cap, TERMINAL_CAP);

	cr_assert_eq(output_stream_wait_retired(), SYSCALL_STATUS_OK);
	cr_assert_eq(sleep_count, 1u);
	cr_assert_eq(dropped_cap, TERMINAL_CAP);
	cr_assert_eq(retired_sinks, 0u);
}

Test(init_output_stream, keeps_writers_connected_across_tty_restart) {
	output_stream_serial = SERIAL_CAP;
	cr_assert_eq(output_stream_set_sink(TTY_CAP, TERMINAL_PID, TTY_PID), SYSCALL_STATUS_OK);
	write_message(CLIENT_PID);
	cr_assert_eq(written_cap, TTY_CAP);

	cr_assert_eq(output_stream_set_sink(TERMINAL_CAP, TERMINAL_PID, PROCESS_PID_INVALID), SYSCALL_STATUS_OK);
	write_message(CLIENT_PID);
	cr_assert_eq(written_cap, TERMINAL_CAP);

	cr_assert_eq(output_stream_set_sink(TTY_CAP, TERMINAL_PID, TTY_PID), SYSCALL_STATUS_OK);
	write_message(CLIENT_PID);
	cr_assert_eq(written_cap, TTY_CAP);
}
