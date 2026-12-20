#include "supervisor_policy.h"

void supervisor_restart_started(struct supervisor_restart_policy* policy, uint64_t now_ns) {
	if (policy == NULL) return;
	policy->started_ns = now_ns;
}

void supervisor_restart_stopped(struct supervisor_restart_policy* policy, uint64_t now_ns) {
	if (policy == NULL) return;
	if (policy->started_ns != 0u && now_ns >= policy->started_ns &&
			now_ns - policy->started_ns >= SUPERVISOR_STABLE_RUNTIME_NS)
		policy->restart_count = 0u;
	policy->started_ns = 0u;
}

bool supervisor_restart_next(struct supervisor_restart_policy* policy, size_t* out_delay_ms) {
	size_t delay = SUPERVISOR_RESTART_BASE_MS;
	if (policy == NULL || out_delay_ms == NULL || policy->restart_count >= SUPERVISOR_RESTART_LIMIT) return false;
	for (unsigned int retry = 0u; retry < policy->restart_count && delay < SUPERVISOR_RESTART_MAX_MS; retry++)
		delay *= 2u;
	if (delay > SUPERVISOR_RESTART_MAX_MS) delay = SUPERVISOR_RESTART_MAX_MS;
	policy->restart_count++;
	*out_delay_ms = delay;
	return true;
}

bool supervisor_service_restart_next(
		enum supervised_process_id id, struct supervisor_restart_policy* policy, size_t* out_delay_ms) {
	if (supervisor_restart_next(policy, out_delay_ms)) return true;
	if (id != SUPERVISED_SESSION_MANAGER || policy == NULL || out_delay_ms == NULL) return false;
	*out_delay_ms = SUPERVISOR_RESTART_MAX_MS;
	return true;
}

#define SUPERVISED_BIT(id) (1ull << (id))

uint64_t supervisor_dependent_mask(enum supervised_process_id provider) {
	switch (provider) {
	case SUPERVISED_REGISTRY:
		return ((1ull << SUPERVISED_PROCESS_COUNT) - 1u) & ~SUPERVISED_BIT(SUPERVISED_REGISTRY);
	case SUPERVISED_CONTEXT_MANAGER:
		return ((1ull << SUPERVISED_PROCESS_COUNT) - 1u) &
		       ~(SUPERVISED_BIT(SUPERVISED_REGISTRY) | SUPERVISED_BIT(SUPERVISED_CONTEXT_MANAGER));
	case SUPERVISED_VFS:
		return SUPERVISED_BIT(SUPERVISED_BOOTFS) | SUPERVISED_BIT(SUPERVISED_DEVICE_MANAGER) |
		       SUPERVISED_BIT(SUPERVISED_INPUT_MANAGER) | SUPERVISED_BIT(SUPERVISED_KEYBOARD_CONTROLLER) |
		       SUPERVISED_BIT(SUPERVISED_TEXT_INPUT) | SUPERVISED_BIT(SUPERVISED_IDENTITY_MANAGER) |
		       SUPERVISED_BIT(SUPERVISED_SESSION_MANAGER) | SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_TERMINAL:
		return SUPERVISED_BIT(SUPERVISED_TTY_SESSION) | SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_TTY_SESSION:
		return SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_INPUT_MANAGER:
		return SUPERVISED_BIT(SUPERVISED_KEYBOARD_CONTROLLER) | SUPERVISED_BIT(SUPERVISED_TEXT_INPUT) |
		       SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_KEYBOARD_CONTROLLER:
		return SUPERVISED_BIT(SUPERVISED_TEXT_INPUT) | SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_TEXT_INPUT:
		return SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_DEVICE_MANAGER:
		return SUPERVISED_BIT(SUPERVISED_INPUT_MANAGER) | SUPERVISED_BIT(SUPERVISED_KEYBOARD_CONTROLLER) |
		       SUPERVISED_BIT(SUPERVISED_TEXT_INPUT) | SUPERVISED_BIT(SUPERVISED_SESSION_MANAGER) |
		       SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_IDENTITY_MANAGER:
		return SUPERVISED_BIT(SUPERVISED_DEVICE_MANAGER) | SUPERVISED_BIT(SUPERVISED_INPUT_MANAGER) |
		       SUPERVISED_BIT(SUPERVISED_KEYBOARD_CONTROLLER) | SUPERVISED_BIT(SUPERVISED_TEXT_INPUT) |
		       SUPERVISED_BIT(SUPERVISED_SESSION_MANAGER) | SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_BOOTFS:
	case SUPERVISED_LOADER:
		return SUPERVISED_BIT(SUPERVISED_SESSION_MANAGER) | SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_SESSION_MANAGER:
		return SUPERVISED_BIT(SUPERVISED_LOGIN);
	case SUPERVISED_TIME:
	case SUPERVISED_LOGIN:
	case SUPERVISED_PROCESS_COUNT:
	default:
		return 0u;
	}
}
