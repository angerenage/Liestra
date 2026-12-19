#pragma once

#include <base/signal.h>
#include <base/syscall.h>

#include <protocol/context_manager.h>

#include "init.h"

/* Create the revocable context branch and dedicated parent domain for a generation. */
syscall_status_t init_session_prepare(struct init_state* init, process_id_t self);

/* Validate the manager's ready signal and install its authenticator. */
syscall_status_t init_session_accept_ready(struct init_state* init, cap_id_t self, process_id_t child,
		environment_id_t environment, const struct signal_message* message);

/* Invalidate authentication, revoke the context branch and terminate the domain.
 * Failed operations retain their authority so cleanup can be retried. */
syscall_status_t init_session_cleanup(struct init_state* init);
