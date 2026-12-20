#pragma once

#include <stdbool.h>

#include <base/cap.h>
#include <base/syscall.h>

#include <protocol/session_manager.h>

#include "frontend.h"

/* Read a login attempt and open a session when its credentials are valid. */
syscall_status_t login_attempt(struct login_frontend* frontend, cap_id_t identities, cap_id_t manager,
		cap_id_t frontend_cap, bool rejected, struct session_open_response* session);
