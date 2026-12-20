#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <protocol/tty_session.h>

#define TTY_INPUT_CAPACITY 4096u

struct tty_input_queue {
	uint8_t bytes[TTY_INPUT_CAPACITY];
	uint8_t marks[TTY_INPUT_CAPACITY];
	size_t head, count, editable;
};

struct tty_input_action {
	uint8_t echo;
	size_t erase;
	bool echo_byte;
	bool interrupt;
};

/* Initialize the default canonical, echoing terminal attributes. */
void tty_attributes_default(struct tty_attributes* attributes);

/* Reject unsupported flag bits and nonzero reserved fields. */
bool tty_attributes_valid(const struct tty_attributes* attributes);

/* Discard all queued input and clear its stored bytes. */
void tty_input_flush(struct tty_input_queue* queue);

/* Reclassify buffered input after an attribute change. */
void tty_input_reconfigure(struct tty_input_queue* queue, const struct tty_attributes* attributes);

/* Process one input byte and report the resulting echo, erase, or interrupt action. */
struct tty_input_action tty_input_receive(
		struct tty_input_queue* queue, const struct tty_attributes* attributes, uint8_t byte);

/* Copy a complete readable prefix without consuming its bytes or EOF markers. */
bool tty_input_available(const struct tty_input_queue* queue, const struct tty_attributes* attributes, size_t capacity,
		uint8_t* output, size_t* out_bytes, size_t* out_items);

/* Remove the specified queue items after a successful read reply. */
void tty_input_consume(struct tty_input_queue* queue, size_t items);
