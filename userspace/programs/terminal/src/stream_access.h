#pragma once

#include <stdbool.h>

#include <base/cap.h>

/* Require terminal management and the right for the requested Stream operation. */
static inline bool terminal_stream_access(cap_rights_t rights, cap_rights_t operation) {
	cap_rights_t required = CAP_CALL | CAP_MANAGE | operation;
	return (rights & required) == required;
}
