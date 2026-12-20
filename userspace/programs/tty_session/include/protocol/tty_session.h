#pragma once

/*
 * TTY session protocol.
 *
 * The session presents a bidirectional Stream and native terminal attributes.
 * A controller selects the foreground reader; a separately granted owner can
 * obtain a process-bound exclusive lease. The session mediates terminal
 * geometry, selection, and clipboard operations as well as input and output.
 *
 * Current specification version: 1.0-beta
 */

#include <stdint.h>

#include <base/cap.h>
#include <base/process.h>

/* Registry identity of the single system TTY session. */
#define TTY_SESSION_NAMESPACE "io"
#define TTY_SESSION_PROTOCOL_NAME "tty"
#define TTY_SESSION_SERVICE_NAME "default"

/* Ordinary clients use the TTY as a bidirectional Stream and may change its attributes. */
#define TTY_SESSION_CLIENT_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_WRITE))

/* Rights installed by init on the controlling shell's standard input. */
#define TTY_SESSION_CONTROL_RIGHTS ((cap_rights_t)(TTY_SESSION_CLIENT_RIGHTS | CAP_MANAGE | CAP_DELEGATE))

/* An owner authority permits a trusted process to request an exclusive lease. */
#define TTY_SESSION_OWNER_RIGHTS ((cap_rights_t)(TTY_SESSION_CLIENT_RIGHTS | CAP_EXEC))

/* A nondelegable lease permits the owner to use and release the exclusive TTY. */
#define TTY_SESSION_LEASE_RIGHTS ((cap_rights_t)(TTY_SESSION_CLIENT_RIGHTS | CAP_DESTROY))

/* Standard input includes write authority so a foreground client can change attributes. */
#define TTY_SESSION_INPUT_RIGHTS TTY_SESSION_CLIENT_RIGHTS

/* The disabled value is distinct from NUL, which remains a valid character. */
#define TTY_CONTROL_DISABLED UINT8_MAX

enum tty_input_flag {
	TTY_INPUT_IGNORE_CR = 1u << 0u,
	TTY_INPUT_CR_TO_NL = 1u << 1u,
	TTY_INPUT_NL_TO_CR = 1u << 2u,
};

enum tty_output_flag {
	TTY_OUTPUT_POSTPROCESS = 1u << 0u,
	TTY_OUTPUT_NL_TO_CRNL = 1u << 1u,
};

enum tty_local_flag {
	TTY_LOCAL_CANONICAL = 1u << 0u,
	TTY_LOCAL_ECHO = 1u << 1u,
	TTY_LOCAL_ECHO_ERASE = 1u << 2u,
	TTY_LOCAL_ECHO_NEWLINE = 1u << 3u,
	TTY_LOCAL_SIGNALS = 1u << 4u,
};

enum tty_control_character {
	TTY_CONTROL_INTERRUPT = 0u,
	TTY_CONTROL_ERASE,
	TTY_CONTROL_KILL,
	TTY_CONTROL_EOF,
	TTY_CONTROL_EOL,
	TTY_CONTROL_COUNT,
};

/*
 * A native attribute set, independent of any platform's struct termios layout.
 * minimum and timeout_deciseconds define noncanonical read completion.
 */
struct tty_attributes {
	uint32_t input_flags;
	uint32_t output_flags;
	uint32_t local_flags;
	uint8_t control[TTY_CONTROL_COUNT];
	uint8_t minimum;
	uint8_t timeout_deciseconds;
	uint8_t reserved;
};

enum tty_attribute_action {
	TTY_ATTRIBUTES_NOW = 0u,
	TTY_ATTRIBUTES_DRAIN,
	TTY_ATTRIBUTES_FLUSH,
};

enum tty_flush_queue {
	TTY_FLUSH_INPUT = 1u << 0u,
	TTY_FLUSH_OUTPUT = 1u << 1u,
};

/* TTY-specific operations following the generic Stream operations. */
enum tty_session_op {
	TTY_SESSION_OP_GET_INFO = 2u,
	TTY_SESSION_OP_GET_CURSOR,
	TTY_SESSION_OP_BEGIN_FOREGROUND,
	TTY_SESSION_OP_ATTACH_FOREGROUND,
	TTY_SESSION_OP_RESTORE_FOREGROUND,
	TTY_SESSION_OP_GET_SELECTION,
	TTY_SESSION_OP_SET_SELECTION,
	TTY_SESSION_OP_CLEAR_SELECTION,
	TTY_SESSION_OP_GET_CLIPBOARD,
	TTY_SESSION_OP_SET_CLIPBOARD,
	TTY_SESSION_OP_GET_ATTRIBUTES,
	TTY_SESSION_OP_SET_ATTRIBUTES,
	TTY_SESSION_OP_FLUSH,
	TTY_SESSION_OP_ACQUIRE_EXCLUSIVE,
	TTY_SESSION_OP_RELEASE_EXCLUSIVE,
	TTY_SESSION_OP_COPY_SELECTION,
};

/* Common header for TTY-specific requests. */
struct tty_session_request_header {
	enum tty_session_op op;
};

/* Request the underlying terminal dimensions. */
struct tty_session_get_info_request {
	struct tty_session_request_header header;
};

/* Terminal dimensions measured in fixed-width character cells. */
struct tty_session_get_info_response {
	uint64_t columns;
	uint64_t rows;
	process_id_t session_pid;
};

/* Request the current terminal cursor position. */
struct tty_session_get_cursor_request {
	struct tty_session_request_header header;
};

/* Current cursor position measured in zero-based character cells. */
struct tty_session_get_cursor_response {
	uint64_t column;
	uint64_t row;
	uint64_t line;
};

/* One cell boundary on a stable retained terminal line. */
struct tty_session_selection_position {
	uint64_t line;
	uint64_t column;
};

/* Request the currently active terminal selection. */
struct tty_session_get_selection_request {
	struct tty_session_request_header header;
};

/* Directional endpoints of the currently active half-open selection. */
struct tty_session_get_selection_response {
	struct tty_session_selection_position anchor;
	struct tty_session_selection_position focus;
};

/* Replace the terminal selection with one nonempty half-open cell range. */
struct tty_session_set_selection_request {
	struct tty_session_request_header header;
	struct tty_session_selection_position anchor;
	struct tty_session_selection_position focus;
};

/* Clear the terminal selection, succeeding when none is active. */
struct tty_session_clear_selection_request {
	struct tty_session_request_header header;
};

/* Request the terminal-owned plain-text clipboard. */
struct tty_session_get_clipboard_request {
	struct tty_session_request_header header;
};

/* Clipboard metadata followed by size bytes of UTF-8 text. */
struct tty_session_get_clipboard_response {
	uint32_t size;
	uint32_t reserved;
	uint8_t text[];
};

/* Replace the clipboard with the size bytes of UTF-8 text that follow. */
struct tty_session_set_clipboard_request {
	struct tty_session_request_header header;
	uint32_t size;
	uint32_t reserved;
	uint8_t text[];
};

/* Largest clipboard value that can be replaced atomically. */
#define TTY_SESSION_CLIPBOARD_CAPACITY (CAP_MAX_REQUEST_SIZE - sizeof(struct tty_session_set_clipboard_request))

/* Select a prepared child process as the foreground input recipient. */
struct tty_session_begin_foreground_request {
	struct tty_session_request_header header;
	process_id_t process_id;
};

/*
 * Supply the process-control capability after the foreground child starts.
 * A successful request transfers ownership of process_cap to the session.
 */
struct tty_session_attach_foreground_request {
	struct tty_session_request_header header;
	cap_id_t process_cap;
	process_id_t process_id;
};

/* Restore the controlling shell as the foreground input recipient. */
struct tty_session_restore_foreground_request {
	struct tty_session_request_header header;
};

/* Read the current attributes; the response is one struct tty_attributes. */
struct tty_session_get_attributes_request {
	struct tty_session_request_header header;
};

/* Apply attributes immediately, after output drains, or after flushing input. */
struct tty_session_set_attributes_request {
	struct tty_session_request_header header;
	enum tty_attribute_action action;
	struct tty_attributes attributes;
};

/* Discard the selected input and/or output queues. */
struct tty_session_flush_request {
	struct tty_session_request_header header;
	uint32_t queues;
};

/* process_cap is a directly delegated read proof on the calling process. */
struct tty_session_acquire_exclusive_request {
	struct tty_session_request_header header;
	cap_id_t process_cap;
};

/* Nondelegable lease bound to the calling process. */
struct tty_session_acquire_exclusive_response {
	cap_id_t lease;
};

/* Release the lease and restore its saved attributes. */
struct tty_session_release_exclusive_request {
	struct tty_session_request_header header;
};

/* Copy the active terminal selection to the clipboard. */
struct tty_session_copy_selection_request {
	struct tty_session_request_header header;
};
