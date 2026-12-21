#include <criterion/criterion.h>

#include "shell.h"

Test(shell_command_target, identifies_programs_and_preserves_original_command) {
	const char* target;
	const char* args[] = {"missing", "argument"};
	cr_assert_eq(shell_sudo_target("sudo", 2u, args, &target), SHELL_SUDO_PROGRAM);
	cr_assert_str_eq(target, "missing");
	cr_assert_eq(shell_sudo_target("other", 2u, args, &target), SHELL_SUDO_NONE);
	cr_assert_str_eq(target, "other");
}

Test(shell_command_target, rejects_missing_commands_and_every_builtin) {
	const char* target;
	cr_assert_eq(shell_sudo_target("sudo", 0u, NULL, &target), SHELL_SUDO_MISSING_COMMAND);
	cr_assert_str_eq(target, "sudo");
	const char* empty[] = {""};
	cr_assert_eq(shell_sudo_target("sudo", 1u, empty, &target), SHELL_SUDO_MISSING_COMMAND);
	const char* builtins[] = {"cd", "exit", "pwd", "echo", "clear"};
	for (size_t i = 0u; i < sizeof(builtins) / sizeof(builtins[0]); i++) {
		const char* args[] = {builtins[i]};
		cr_assert_eq(shell_sudo_target("sudo", 1u, args, &target), SHELL_SUDO_BUILTIN);
		cr_assert_str_eq(target, builtins[i]);
	}
}
