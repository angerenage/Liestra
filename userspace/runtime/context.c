#include <system/capability.h>
#include <runtime/context.h>

static cap_id_t current_context_cap = CAP_ID_INVALID;

syscall_status_t context_set_capability(cap_id_t context_cap) {
	cap_id_t previous = __atomic_exchange_n(&current_context_cap, context_cap, __ATOMIC_ACQ_REL);
	if (previous == CAP_ID_INVALID || previous == context_cap) return SYSCALL_STATUS_OK;
	return cap_drop(previous);
}

cap_id_t context_get_capability(void) {
	return __atomic_load_n(&current_context_cap, __ATOMIC_ACQUIRE);
}
