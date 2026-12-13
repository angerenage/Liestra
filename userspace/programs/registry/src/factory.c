#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/thread.h>

#include "registry.h"

/* Untrusted factory calls must not hold up the catalogue loop. Bound the number
 * of admitted invocations, exhaustion is reported to the requesting client. */
#define REGISTRY_MAX_FACTORY_JOBS 32u
static unsigned active_jobs;

static bool grant_valid(cap_id_t capability) {
	bool valid = false;
	return cap_valid(capability, &valid) == SYSCALL_STATUS_OK && valid;
}

static bool context_valid(const struct registry_factory_job* job) {
	bool valid = false;
	return process_validate_capability(job->self, job->context, REGISTRY_ACQUIRE_CONTEXT_RIGHTS, &valid) ==
	               SYSCALL_STATUS_OK &&
	       valid;
}

static bool bypass_valid(const struct registry_factory_job* job) {
	bool valid = false;
	return job->bypass_guard == CAP_ID_INVALID ||
	       (process_validate_capability(job->self, job->bypass_guard, CAP_CALL, &valid) == SYSCALL_STATUS_OK && valid);
}

static enum registry_status factory_status(syscall_status_t status) {
	if (status == SYSCALL_STATUS_UNAVAILABLE) return REGISTRY_STATUS_NOT_FOUND;
	if (status == SYSCALL_STATUS_DENIED || status == SYSCALL_STATUS_BAD_ARGUMENT) return REGISTRY_STATUS_DENIED;
	return REGISTRY_STATUS_RESOURCE_FAILURE;
}

static void factory_worker(const struct registry_factory_job* job) {
	struct registry_factory_acquire_request request = {
		.op = REGISTRY_FACTORY_OP_ACQUIRE,
		.rights = job->rights | CAP_DELEGATE,
	};
	struct registry_factory_acquire_response response = {0};
	cap_id_t result = CAP_ID_INVALID;
	cap_id_t delegated = CAP_ID_INVALID;
	enum registry_status status = REGISTRY_STATUS_DENIED;
	bool valid = false;
	size_t size = 0u;
	bool invoked = false;

	if (!grant_valid(job->authority_guard) || !context_valid(job) || !bypass_valid(job)) goto done;
	if (cap_delegate(job->context, job->owner, REGISTRY_FACTORY_CONTEXT_RIGHTS, &request.context_cap) !=
			SYSCALL_STATUS_OK)
		goto done;
	invoked = true;
	syscall_status_t call_status =
			cap_call(job->factory, &request, sizeof(request), &response, sizeof(response), &size);
	if (call_status != SYSCALL_STATUS_OK) status = factory_status(call_status);
	else if (size != sizeof(response) || response.capability == CAP_ID_INVALID ||
			 response.capability == job->advertised_factory || response.capability == job->factory)
		status = REGISTRY_STATUS_DENIED;
	else {
		call_status = process_validate_delegated_capability(
				job->self, response.capability, request.rights, job->owner, CAP_ID_INVALID, &valid);
		if (call_status != SYSCALL_STATUS_OK) status = REGISTRY_STATUS_RESOURCE_FAILURE;
		else if (!valid) status = REGISTRY_STATUS_DENIED;
		else {
			result = response.capability;
			status = REGISTRY_STATUS_OK;
		}
	}
	/* A dynamic factory may now drop the source of the validated delegation.
	 * The context grant ID is the correlation key even if already dropped. */
	const struct registry_factory_finish_request finish = {
		.op = REGISTRY_FACTORY_OP_FINISH,
		.context_cap = request.context_cap,
	};
	call_status = cap_call(job->factory, &finish, sizeof(finish), NULL, 0u, &size);
	if (status == REGISTRY_STATUS_OK && (call_status != SYSCALL_STATUS_OK || size != 0u))
		status = REGISTRY_STATUS_RESOURCE_FAILURE;
	if (status != REGISTRY_STATUS_OK) goto done;
	if (!grant_valid(job->authority_guard) || !context_valid(job) || !bypass_valid(job)) {
		status = REGISTRY_STATUS_DENIED;
		goto done;
	}
	if (cap_delegate(result, job->target, job->rights, &delegated) != SYSCALL_STATUS_OK) {
		status = REGISTRY_STATUS_RESOURCE_FAILURE;
		goto done;
	}
	/* Retraction below also covers revocation racing with result delegation. */
	if (!bypass_valid(job)) status = REGISTRY_STATUS_DENIED;

done:
	if (status != REGISTRY_STATUS_OK && invoked) (void)cap_revoke(request.context_cap, 0u);
	/* Remove the registry proof before waking the client. The client's normal
	 * retraction is then harmless and successful derived descendants survive. */
	if (cap_drop(job->context) != SYSCALL_STATUS_OK && status == REGISTRY_STATUS_OK) status = REGISTRY_STATUS_DENIED;
	if (status != REGISTRY_STATUS_OK && delegated != CAP_ID_INVALID) {
		(void)cap_revoke(delegated, 0u);
		delegated = CAP_ID_INVALID;
	}
	syscall_status_t replied;
	if (job->privileged) {
		const struct registry_grant_response reply = {.status = status, .capability = delegated};
		replied = channel_reply(job->call_id, &reply, sizeof(reply), SYSCALL_STATUS_OK);
	}
	else {
		const struct registry_acquire_response reply = {
			.status = status,
			.handle = {.info = job->info, .owner = job->owner, .capability = delegated},
		};
		replied = channel_reply(job->call_id, &reply, sizeof(reply), SYSCALL_STATUS_OK);
	}
	if (replied != SYSCALL_STATUS_OK && delegated != CAP_ID_INVALID) (void)cap_revoke(delegated, 0u);
	if (result != CAP_ID_INVALID) (void)cap_drop(result);
	(void)cap_drop(job->factory);
	if (job->bypass_guard != CAP_ID_INVALID) (void)cap_drop(job->bypass_guard);
	__atomic_sub_fetch(&active_jobs, 1u, __ATOMIC_RELEASE);
	thread_exit(0u);
}

enum registry_status registry_factory_start(const struct registry_factory_job* job) {
	unsigned count = __atomic_load_n(&active_jobs, __ATOMIC_ACQUIRE);
	for (;;) {
		if (count >= REGISTRY_MAX_FACTORY_JOBS) return REGISTRY_STATUS_RESOURCE_FAILURE;
		if (__atomic_compare_exchange_n(&active_jobs, &count, count + 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			break;
	}
	if (process_spawn_detached_thread(job->self, (uintptr_t)factory_worker, job, sizeof(*job), NULL, 0u) !=
			SYSCALL_STATUS_OK) {
		__atomic_sub_fetch(&active_jobs, 1u, __ATOMIC_RELEASE);
		return REGISTRY_STATUS_RESOURCE_FAILURE;
	}
	return REGISTRY_STATUS_OK;
}
