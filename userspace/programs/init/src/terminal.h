#pragma once

#include <base/signal.h>
#include <base/syscall.h>

#include "init.h"

/* Accept only a live terminal grant directly delegated by the launched process. */
syscall_status_t init_terminal_accept_ready(
		struct init_state* init, cap_id_t self, process_id_t child, const struct signal_message* message);

/* Revoke the terminal grant and its descendants; retain it if cleanup fails. */
syscall_status_t init_terminal_cleanup(struct init_state* init);
