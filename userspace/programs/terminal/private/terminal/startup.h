#pragma once

#include <terminal/protocol.h>

/* The terminal delegates this grant directly to init in its ready signal. */
#define TERMINAL_BOOTSTRAP_RIGHTS ((cap_rights_t)(TERMINAL_TTY_RIGHTS | CAP_DELEGATE | CAP_REVOKE))

enum terminal_startup_capability {
	TERMINAL_STARTUP_FRAMEBUFFER,
	TERMINAL_STARTUP_READY,
	TERMINAL_STARTUP_CAPABILITY_COUNT,
};
