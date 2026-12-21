#include <stddef.h>
#include <stdio.h>

#include <base/cap.h>

#include "text_input.h"

#define TEXT_INPUT_DEFAULT_LAYOUT_PATH "/etc/keyboard_qwerty.xml"

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	static struct text_input input;
	if (capc != 0u || capv != NULL) {
		printf("text input: unexpected startup capabilities\n");
		return 1;
	}
	if (argc < 1 || argc > 2 || (argc == 2 && (argv == NULL || argv[1] == NULL || argv[1][0] != '/'))) {
		printf("text input: expected at most one absolute LDML layout path\n");
		return 1;
	}
	const char* layout_path = argc == 1 ? TEXT_INPUT_DEFAULT_LAYOUT_PATH : argv[1];
	if (!text_input_initialize(&input, layout_path)) {
		printf("text input: initialization failed\n");
		return 1;
	}
	int result = text_input_run(&input);
	printf("text input: translation stopped after an error\n");
	return result;
}
