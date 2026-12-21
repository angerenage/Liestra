#include <string.h>

#include "shell.h"

bool shell_is_builtin(const char* name) {
	return name != NULL && (strcmp(name, "cd") == 0 || strcmp(name, "pwd") == 0 || strcmp(name, "echo") == 0 ||
								   strcmp(name, "exit") == 0 || strcmp(name, "clear") == 0);
}

enum shell_sudo_target_result shell_sudo_target(
		const char* command, size_t argc, const char* const argv[], const char** out_target) {
	if (out_target != NULL) *out_target = command;
	if (command == NULL || strcmp(command, "sudo") != 0) return SHELL_SUDO_NONE;
	if (argc == 0u || argv == NULL || argv[0] == NULL || argv[0][0] == '\0') return SHELL_SUDO_MISSING_COMMAND;
	if (out_target != NULL) *out_target = argv[0];
	return shell_is_builtin(argv[0]) ? SHELL_SUDO_BUILTIN : SHELL_SUDO_PROGRAM;
}
