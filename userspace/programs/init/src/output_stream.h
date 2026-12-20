#pragma once

#include <base/cap.h>
#include <base/syscall.h>

/* Provide a write-only Stream for early output and supervised services. */
syscall_status_t output_stream_create(cap_id_t serial_cap, cap_id_t* out_stream_cap);

/* Replace the output destination. On success, takes ownership of sink. */
syscall_status_t output_stream_set_sink(cap_id_t sink, process_id_t terminal_pid, process_id_t tty_pid);

/* Wait until writes using all replaced destinations have completed. */
syscall_status_t output_stream_wait_retired(void);
