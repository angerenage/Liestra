#include "discipline.h"

#include <string.h>

#include <criterion/criterion.h>

static void put(struct tty_input_queue* queue, const struct tty_attributes* attributes, const char* text) {
	for (size_t i = 0u; text[i] != '\0'; i++) (void)tty_input_receive(queue, attributes, (uint8_t)text[i]);
}

Test(tty_discipline, canonical_reads_wait_for_a_delimiter_and_preserve_line_boundaries) {
	struct tty_input_queue queue = {0};
	struct tty_attributes attributes;
	uint8_t output[32];
	size_t bytes, items;
	tty_attributes_default(&attributes);
	put(&queue, &attributes, "hello");
	cr_assert_not(tty_input_available(&queue, &attributes, sizeof(output), output, &bytes, &items));
	put(&queue, &attributes, "\nworld\n");
	cr_assert(tty_input_available(&queue, &attributes, 3u, output, &bytes, &items));
	cr_assert_eq(bytes, 3u);
	cr_assert_arr_eq(output, "hel", 3u);
	tty_input_consume(&queue, items);
	cr_assert(tty_input_available(&queue, &attributes, sizeof(output), output, &bytes, &items));
	cr_assert_eq(bytes, 3u);
	cr_assert_arr_eq(output, "lo\n", 3u);
	tty_input_consume(&queue, items);
	cr_assert(tty_input_available(&queue, &attributes, sizeof(output), output, &bytes, &items));
	cr_assert_eq(bytes, 6u);
	cr_assert_arr_eq(output, "world\n", 6u);
}

Test(tty_discipline, eof_and_erase_have_canonical_semantics) {
	struct tty_input_queue queue = {0};
	struct tty_attributes attributes;
	uint8_t output[16];
	size_t bytes, items;
	tty_attributes_default(&attributes);
	put(&queue, &attributes, "a\xc3\xa9");
	struct tty_input_action action = tty_input_receive(&queue, &attributes, attributes.control[TTY_CONTROL_ERASE]);
	cr_assert_eq(action.erase, 1u);
	(void)tty_input_receive(&queue, &attributes, attributes.control[TTY_CONTROL_EOF]);
	cr_assert(tty_input_available(&queue, &attributes, sizeof(output), output, &bytes, &items));
	cr_assert_eq(bytes, 1u);
	cr_assert_eq(output[0], 'a');
	tty_input_consume(&queue, items);
	(void)tty_input_receive(&queue, &attributes, attributes.control[TTY_CONTROL_EOF]);
	cr_assert(tty_input_available(&queue, &attributes, sizeof(output), output, &bytes, &items));
	cr_assert_eq(bytes, 0u);
	cr_assert_eq(items, 1u);
	tty_input_consume(&queue, items);
	cr_assert_eq(queue.count, 0u);
}

Test(tty_discipline, attributes_control_translation_echo_and_interrupts) {
	struct tty_input_queue queue = {0};
	struct tty_attributes attributes;
	tty_attributes_default(&attributes);
	attributes.local_flags &= ~(TTY_LOCAL_CANONICAL | TTY_LOCAL_ECHO);
	struct tty_input_action action = tty_input_receive(&queue, &attributes, '\r');
	cr_assert_not(action.echo_byte);
	cr_assert_eq(queue.bytes[queue.head], '\n');
	attributes.control[TTY_CONTROL_INTERRUPT] = 24u;
	action = tty_input_receive(&queue, &attributes, 3u);
	cr_assert_not(action.interrupt);
	action = tty_input_receive(&queue, &attributes, 24u);
	cr_assert(action.interrupt);
	cr_assert_eq(queue.count, 0u);
	attributes.reserved = 1u;
	cr_assert_not(tty_attributes_valid(&attributes));
}
