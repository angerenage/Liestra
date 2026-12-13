#pragma once

#include <base/syscall.h>

/* Take ownership of a context capability and drop the previously installed grant. */
syscall_status_t context_set_capability(cap_id_t context_cap);

/* Return a borrowed context capability valid until the next replacement. */
cap_id_t context_get_capability(void);
