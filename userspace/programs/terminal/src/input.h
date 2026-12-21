#pragma once

#include <stdbool.h>
#include <stdint.h>

#include <base/cap.h>
#include <base/process.h>

struct terminal;
struct terminal_input;

/* Allocate terminal input state bound to one renderer. */
struct terminal_input* terminal_input_create(struct terminal* terminal);

/* Start the text and pointer input consumers. */
bool terminal_input_start(struct terminal_input* input);

/* Cancel the consumers, fail pending reads, and release input state. */
void terminal_input_destroy(struct terminal_input* input);

/* Validate and either complete or retain one blocking Stream read. */
bool terminal_input_read(struct terminal_input* input, const struct cap_request* call, const uint8_t* request_data);

/* Invalidate older work, discard unread bytes, and checkpoint upstream input. */
bool terminal_input_discard(struct terminal_input* input);

/* Suppress or permit pre-edit rendering in step with the TTY's echo state. */
bool terminal_input_set_preedit_enabled(struct terminal_input* input, bool enabled);
