#include "../src/arguments.h"

#include <stdlib.h>
#include <string.h>

#include <criterion/criterion.h>

#include "../src/supervisor_policy.h"

Test(init_arguments, validates_exact_argument_payload) {
	static const char valid[] = "first\0second=value\0third\0";
	static const char unterminated[] = {'f', 'i', 'r', 's', 't'};

	cr_assert(init_arguments_valid(3u, valid, sizeof(valid) - 1u));
	cr_assert_not(init_arguments_valid(2u, valid, sizeof(valid) - 1u));
	cr_assert_not(init_arguments_valid(4u, valid, sizeof(valid) - 1u));
	cr_assert_not(init_arguments_valid(1u, unterminated, sizeof(unterminated)));
	cr_assert_not(init_arguments_valid(1u, NULL, 1u));
	cr_assert_not(init_arguments_valid(0u, valid, sizeof(valid) - 1u));
	cr_assert(init_arguments_valid(0u, NULL, 0u));
}

Test(init_arguments, creates_a_vector_without_copying_strings) {
	static const char payload[] = "first\0second=value\0third\0";
	struct init_state init = {.argc = 3u, .argv_data = payload, .argv_size = sizeof(payload) - 1u};
	const char** argv = NULL;

	cr_assert(init_arguments_vector(&init, &argv));
	cr_assert_not_null(argv);
	cr_assert_eq(argv[0], payload);
	cr_assert_eq(argv[1], payload + sizeof("first"));
	cr_assert_eq(argv[2], payload + sizeof("first") + sizeof("second=value"));
	cr_assert_str_eq(argv[0], "first");
	cr_assert_str_eq(argv[1], "second=value");
	cr_assert_str_eq(argv[2], "third");
	free(argv);
}

Test(init_arguments, handles_empty_and_invalid_state) {
	struct init_state empty = {0};
	struct init_state invalid = {.argc = 1u, .argv_data = "missing terminator", .argv_size = 4u};
	const char** argv = (const char**)1;

	cr_assert(init_arguments_vector(&empty, &argv));
	cr_assert_null(argv);
	cr_assert_not(init_arguments_vector(&invalid, &argv));
	cr_assert_null(argv);
	cr_assert_not(init_arguments_vector(NULL, &argv));
	cr_assert_null(argv);
	cr_assert_not(init_arguments_vector(&empty, NULL));
}

Test(init_supervisor, restart_backoff_is_capped_and_bounded) {
	struct supervisor_restart_policy policy = {0};
	const size_t expected[] = {250u, 500u, 1000u, 2000u, 4000u, 4000u, 4000u, 4000u};
	for (size_t i = 0u; i < sizeof(expected) / sizeof(expected[0]); i++) {
		size_t delay = 0u;
		cr_assert(supervisor_restart_next(&policy, &delay));
		cr_assert_eq(delay, expected[i]);
	}
	size_t delay = 0u;
	cr_assert_not(supervisor_restart_next(&policy, &delay));
}

Test(init_supervisor, only_a_stable_run_resets_restart_history) {
	struct supervisor_restart_policy policy = {0};
	size_t delay;
	cr_assert(supervisor_restart_next(&policy, &delay));
	cr_assert(supervisor_restart_next(&policy, &delay));

	supervisor_restart_started(&policy, 100u);
	supervisor_restart_stopped(&policy, 100u + SUPERVISOR_STABLE_RUNTIME_NS - 1u);
	cr_assert_eq(policy.restart_count, 2u);

	supervisor_restart_started(&policy, 100u);
	supervisor_restart_stopped(&policy, 100u + SUPERVISOR_STABLE_RUNTIME_NS);
	cr_assert_eq(policy.restart_count, 0u);
}

Test(init_supervisor, dependency_loss_selects_transitive_running_dependents) {
	const uint64_t login = 1ull << SUPERVISED_LOGIN;
	const uint64_t text_input = 1ull << SUPERVISED_TEXT_INPUT;
	const uint64_t keyboard = 1ull << SUPERVISED_KEYBOARD_CONTROLLER;
	const uint64_t input_manager = 1ull << SUPERVISED_INPUT_MANAGER;
	const uint64_t device_manager = 1ull << SUPERVISED_DEVICE_MANAGER;
	const uint64_t identity_manager = 1ull << SUPERVISED_IDENTITY_MANAGER;
	const uint64_t session_manager = 1ull << SUPERVISED_SESSION_MANAGER;
	const uint64_t context_dependents = ((1ull << SUPERVISED_PROCESS_COUNT) - 1u) &
	                                    ~((1ull << SUPERVISED_REGISTRY) | (1ull << SUPERVISED_CONTEXT_MANAGER));

	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_TERMINAL), (1ull << SUPERVISED_TTY_SESSION) | login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_TTY_SESSION), login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_INPUT_MANAGER), keyboard | text_input | login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_KEYBOARD_CONTROLLER), text_input | login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_TEXT_INPUT), login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_DEVICE_MANAGER),
			input_manager | keyboard | text_input | session_manager | login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_CONTEXT_MANAGER), context_dependents);
	cr_assert((supervisor_dependent_mask(SUPERVISED_VFS) &
					  ((1ull << SUPERVISED_BOOTFS) | device_manager | identity_manager | login)) ==
			  ((1ull << SUPERVISED_BOOTFS) | device_manager | identity_manager | login));
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_IDENTITY_MANAGER),
			device_manager | input_manager | keyboard | text_input | session_manager | login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_LOADER), session_manager | login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_BOOTFS), session_manager | login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_SESSION_MANAGER), login);
	cr_assert_eq(supervisor_dependent_mask(SUPERVISED_LOGIN), 0u);
	cr_assert_eq(__builtin_popcountll(supervisor_dependent_mask(SUPERVISED_REGISTRY)), SUPERVISED_PROCESS_COUNT - 1u);
}

Test(init_supervisor, session_manager_retries_do_not_exhaust_the_supervisor) {
	struct supervisor_restart_policy policy = {0};
	size_t delay = 0u;
	for (unsigned i = 0u; i < SUPERVISOR_RESTART_LIMIT + 3u; i++)
		cr_assert(supervisor_service_restart_next(SUPERVISED_SESSION_MANAGER, &policy, &delay));
	cr_assert_eq(delay, SUPERVISOR_RESTART_MAX_MS);
	cr_assert_eq(policy.restart_count, SUPERVISOR_RESTART_LIMIT);
	cr_assert_not(supervisor_service_restart_next(SUPERVISED_IDENTITY_MANAGER, &policy, &delay));
}
