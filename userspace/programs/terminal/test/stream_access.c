#include "stream_access.h"

#include <criterion/criterion.h>
#include <terminal/protocol.h>

Test(terminal_stream_access, call_alone_cannot_read_or_write) {
	cr_assert_not(terminal_stream_access(CAP_CALL, CAP_READ));
	cr_assert_not(terminal_stream_access(CAP_CALL, CAP_WRITE));
}

Test(terminal_stream_access, input_and_output_grants_do_not_grant_each_others_operations) {
	cr_assert(terminal_stream_access(TERMINAL_INPUT_RIGHTS, CAP_READ));
	cr_assert_not(terminal_stream_access(TERMINAL_INPUT_RIGHTS, CAP_WRITE));
	cr_assert(terminal_stream_access(TERMINAL_OUTPUT_RIGHTS, CAP_WRITE));
	cr_assert_not(terminal_stream_access(TERMINAL_OUTPUT_RIGHTS, CAP_READ));
}

Test(terminal_stream_access, tty_requires_call_and_management_for_both_operations) {
	cr_assert(terminal_stream_access(TERMINAL_TTY_RIGHTS, CAP_READ));
	cr_assert(terminal_stream_access(TERMINAL_TTY_RIGHTS, CAP_WRITE));
	cr_assert_not(terminal_stream_access(TERMINAL_TTY_RIGHTS & ~CAP_MANAGE, CAP_READ));
	cr_assert_not(terminal_stream_access(TERMINAL_TTY_RIGHTS & ~CAP_MANAGE, CAP_WRITE));
	cr_assert_not(terminal_stream_access(TERMINAL_TTY_RIGHTS & ~CAP_CALL, CAP_READ));
	cr_assert_not(terminal_stream_access(TERMINAL_TTY_RIGHTS & ~CAP_CALL, CAP_WRITE));
}
