#pragma once

#include <stdbool.h>
#include <stddef.h>

#include <base/cap.h>
#include <base/syscall.h>

#include <protocol/session_manager.h>

#include "tty.h"

#define LOGIN_FRONTEND_OBJECT_ID 1u

struct login_frontend {
	struct login_tty tty;
	process_id_t manager_pid;
	process_id_t login_pid;
	identity_uid_t opening_uid;
	bool opening;
	bool opening_prompted;
};

/* The dispatcher replies only to calls made by the trusted Session Manager. */
void login_frontend_dispatch(struct login_frontend* frontend, const struct cap_request* call, const void* data);
