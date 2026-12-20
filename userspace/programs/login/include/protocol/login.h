#pragma once

#include <base/cap.h>

/* Init passes the Session Manager PID as argv[0]. The TTY controller is stdin. */
enum login_startup_capability {
	LOGIN_STARTUP_SESSION_MANAGER,
	LOGIN_STARTUP_TTY_OWNER,
	LOGIN_STARTUP_IDENTITY_MANAGER,
	LOGIN_STARTUP_CAPABILITY_COUNT,
};

#define LOGIN_SESSION_MANAGER_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_EXEC))
#define LOGIN_IDENTITY_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ))
