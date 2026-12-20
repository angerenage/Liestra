#include "discipline.h"

#include <string.h>

enum input_mark { INPUT_DATA = 0u, INPUT_END = 1u, INPUT_EOF = 2u };

static size_t index_at(const struct tty_input_queue* queue, size_t offset) {
	return (queue->head + offset) % TTY_INPUT_CAPACITY;
}

static bool matches(uint8_t byte, uint8_t control) {
	return control != TTY_CONTROL_DISABLED && byte == control;
}

void tty_attributes_default(struct tty_attributes* attributes) {
	*attributes = (struct tty_attributes){
		.input_flags = TTY_INPUT_CR_TO_NL,
		.output_flags = TTY_OUTPUT_POSTPROCESS | TTY_OUTPUT_NL_TO_CRNL,
		.local_flags = TTY_LOCAL_CANONICAL | TTY_LOCAL_ECHO | TTY_LOCAL_ECHO_ERASE | TTY_LOCAL_SIGNALS,
		.control =
				{[TTY_CONTROL_INTERRUPT] = 3u,
					[TTY_CONTROL_ERASE] = 127u,
					[TTY_CONTROL_KILL] = 21u,
					[TTY_CONTROL_EOF] = 4u,
					[TTY_CONTROL_EOL] = TTY_CONTROL_DISABLED},
		.minimum = 1u,
	};
}

bool tty_attributes_valid(const struct tty_attributes* attributes) {
	const uint32_t input = TTY_INPUT_IGNORE_CR | TTY_INPUT_CR_TO_NL | TTY_INPUT_NL_TO_CR;
	const uint32_t output = TTY_OUTPUT_POSTPROCESS | TTY_OUTPUT_NL_TO_CRNL;
	const uint32_t local =
			TTY_LOCAL_CANONICAL | TTY_LOCAL_ECHO | TTY_LOCAL_ECHO_ERASE | TTY_LOCAL_ECHO_NEWLINE | TTY_LOCAL_SIGNALS;
	return attributes != NULL && (attributes->input_flags & ~input) == 0u &&
	       (attributes->output_flags & ~output) == 0u && (attributes->local_flags & ~local) == 0u &&
	       attributes->reserved == 0u;
}

void tty_input_flush(struct tty_input_queue* queue) {
	memset(queue->bytes, 0, sizeof(queue->bytes));
	memset(queue->marks, 0, sizeof(queue->marks));
	queue->head = queue->count = queue->editable = 0u;
}

void tty_input_reconfigure(struct tty_input_queue* queue, const struct tty_attributes* attributes) {
	queue->editable = 0u;
	for (size_t i = 0u; i < queue->count; i++) {
		size_t index = index_at(queue, i);
		if (queue->marks[index] == INPUT_EOF) {
			queue->editable = 0u;
			continue;
		}

		if (queue->marks[index] == INPUT_END || queue->bytes[index] == '\n' ||
				matches(queue->bytes[index], attributes->control[TTY_CONTROL_EOL])) {
			queue->marks[index] = INPUT_END;
			queue->editable = 0u;
		}
		else {
			queue->marks[index] = INPUT_DATA;
			queue->editable++;
		}
	}
}

static void append(struct tty_input_queue* queue, uint8_t byte, enum input_mark mark) {
	size_t index = index_at(queue, queue->count++);
	queue->bytes[index] = byte;
	queue->marks[index] = mark;
}

static void erase_character(struct tty_input_queue* queue) {
	uint8_t byte;
	do {
		queue->count--;
		queue->editable--;

		size_t index = index_at(queue, queue->count);
		byte = queue->bytes[index];
		queue->bytes[index] = queue->marks[index] = 0u;
	} while (queue->editable != 0u && (byte & 0xc0u) == 0x80u);
}

struct tty_input_action tty_input_receive(
		struct tty_input_queue* queue, const struct tty_attributes* attributes, uint8_t byte) {
	struct tty_input_action action = {0};
	bool canonical = (attributes->local_flags & TTY_LOCAL_CANONICAL) != 0u;
	bool echo = (attributes->local_flags & TTY_LOCAL_ECHO) != 0u;

	if (byte == '\r') {
		if ((attributes->input_flags & TTY_INPUT_IGNORE_CR) != 0u) return action;
		if ((attributes->input_flags & TTY_INPUT_CR_TO_NL) != 0u) byte = '\n';
	}
	else if (byte == '\n' && (attributes->input_flags & TTY_INPUT_NL_TO_CR) != 0u) {
		byte = '\r';
	}

	if ((attributes->local_flags & TTY_LOCAL_SIGNALS) != 0u &&
			matches(byte, attributes->control[TTY_CONTROL_INTERRUPT])) {
		tty_input_flush(queue);
		action.interrupt = true;
		return action;
	}
	if (canonical && matches(byte, attributes->control[TTY_CONTROL_ERASE])) {
		if (queue->editable != 0u) {
			erase_character(queue);
			if (echo && (attributes->local_flags & TTY_LOCAL_ECHO_ERASE) != 0u) action.erase = 1u;
		}
		return action;
	}
	if (canonical && matches(byte, attributes->control[TTY_CONTROL_KILL])) {
		while (queue->editable != 0u) {
			erase_character(queue);
			if (echo && (attributes->local_flags & TTY_LOCAL_ECHO_ERASE) != 0u) action.erase++;
		}
		return action;
	}
	if (canonical && matches(byte, attributes->control[TTY_CONTROL_EOF])) {
		if (queue->editable != 0u) {
			queue->marks[index_at(queue, queue->count - 1u)] = INPUT_END;
			queue->editable = 0u;
		}
		else if (queue->count < TTY_INPUT_CAPACITY) {
			append(queue, 0u, INPUT_EOF);
		}
		return action;
	}

	bool end = canonical && (byte == '\n' || matches(byte, attributes->control[TTY_CONTROL_EOL]));
	if (queue->count == TTY_INPUT_CAPACITY || (canonical && !end && queue->count == TTY_INPUT_CAPACITY - 1u))
		return action;
	append(queue, byte, end ? INPUT_END : INPUT_DATA);
	queue->editable = end ? 0u : queue->editable + 1u;

	if (echo || (byte == '\n' && (attributes->local_flags & TTY_LOCAL_ECHO_NEWLINE) != 0u)) {
		action.echo = byte;
		action.echo_byte = true;
	}
	return action;
}

bool tty_input_available(const struct tty_input_queue* queue, const struct tty_attributes* attributes, size_t capacity,
		uint8_t* output, size_t* out_bytes, size_t* out_items) {
	bool canonical = (attributes->local_flags & TTY_LOCAL_CANONICAL) != 0u;
	bool complete = !canonical;
	size_t bytes = 0u, items = 0u;
	for (size_t i = 0u; i < queue->count; i++) {
		size_t index = index_at(queue, i);
		if (queue->marks[index] == INPUT_EOF) {
			if (bytes == 0u) items++;
			complete = true;
			break;
		}

		if (bytes == capacity) break;
		output[bytes++] = queue->bytes[index];
		items++;

		if (queue->marks[index] == INPUT_END && canonical) {
			complete = true;
			break;
		}
	}

	if (canonical && !complete && bytes == capacity) {
		for (size_t i = items; i < queue->count; i++)
			if (queue->marks[index_at(queue, i)] != INPUT_DATA) {
				complete = true;
				break;
			}
	}

	*out_bytes = bytes;
	*out_items = items;
	return complete && (bytes != 0u || items != 0u);
}

void tty_input_consume(struct tty_input_queue* queue, size_t items) {
	for (size_t i = 0u; i < items; i++) {
		size_t index = index_at(queue, i);
		queue->bytes[index] = queue->marks[index] = 0u;
	}

	queue->head = index_at(queue, items);
	queue->count -= items;
	if (queue->editable > queue->count) queue->editable = queue->count;
}
