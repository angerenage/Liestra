#include <setjmp.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/thread.h>

#include <criterion/criterion.h>

#include "registry.h"

static jmp_buf worker_exit;
static bool valid_result = true;
static bool guard_live = true;
static bool reply_fails;
static bool revoke_on_finish;
static bool use_bypass;
static bool bypass_live = true;
static bool revoke_bypass_on_finish;
static bool revoke_bypass_on_delegate;
static bool proof_dropped;
static unsigned acquisitions, finishes, result_drops, revocations, bypass_drops;
static struct registry_acquire_response delivered;

syscall_status_t process_spawn_detached_thread(
		cap_id_t self, uintptr_t entry, const void* arg, size_t size, const char* name, size_t length) {
	(void)self;
	(void)name;
	(void)length;
	cr_assert_eq(size, sizeof(struct registry_factory_job));
	if (setjmp(worker_exit) == 0) ((void (*)(const struct registry_factory_job*))entry)(arg);
	return SYSCALL_STATUS_OK;
}

_Noreturn void thread_exit(uintptr_t code) {
	cr_assert_eq(code, 0u);
	longjmp(worker_exit, 1);
}

syscall_status_t cap_valid(cap_id_t cap, bool* valid) {
	*valid = cap == 40u ? guard_live : true;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_capability(cap_id_t self, cap_id_t cap, cap_rights_t rights, bool* valid) {
	cr_assert_eq(self, 10u);
	if (cap == 41u) {
		cr_assert_eq(rights, CAP_CALL);
		*valid = bypass_live;
	}
	else {
		cr_assert_eq(cap, 20u);
		cr_assert_eq(rights, REGISTRY_ACQUIRE_CONTEXT_RIGHTS);
		*valid = true;
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t cap, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	if (cap == 20u) {
		cr_assert_eq(target, 100u);
		cr_assert_eq(rights, REGISTRY_FACTORY_CONTEXT_RIGHTS);
		*out = 21u;
	}
	else {
		cr_assert_eq(cap, 50u);
		cr_assert_eq(target, 200u);
		cr_assert_eq(rights, CAP_CALL);
		*out = 51u;
		if (revoke_bypass_on_delegate) bypass_live = false;
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_call(
		cap_id_t cap, const void* data, size_t size, void* response, size_t capacity, size_t* returned) {
	cr_assert_eq(cap, 30u);
	if (*(const uint32_t*)data == REGISTRY_FACTORY_OP_ACQUIRE) {
		const struct registry_factory_acquire_request* request = data;
		cr_assert_eq(size, sizeof(*request));
		cr_assert_eq(request->context_cap, 21u);
		cr_assert_eq(request->rights, CAP_CALL | CAP_DELEGATE);
		cr_assert_eq(capacity, sizeof(struct registry_factory_acquire_response));
		*(struct registry_factory_acquire_response*)response = (struct registry_factory_acquire_response){50u};
		*returned = capacity;
		acquisitions++;
	}
	else {
		const struct registry_factory_finish_request* request = data;
		cr_assert_eq(request->op, REGISTRY_FACTORY_OP_FINISH);
		cr_assert_eq(size, sizeof(*request));
		cr_assert_eq(request->context_cap, 21u);
		*returned = 0u;
		finishes++;
		if (revoke_on_finish) guard_live = false;
		if (revoke_bypass_on_finish) bypass_live = false;
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_delegated_capability(
		cap_id_t self, cap_id_t cap, cap_rights_t rights, process_id_t delegator, cap_id_t provider, bool* valid) {
	cr_assert_eq(self, 10u);
	cr_assert_eq(cap, 50u);
	cr_assert_eq(rights, CAP_CALL | CAP_DELEGATE);
	cr_assert_eq(delegator, 100u);
	cr_assert_eq(provider, CAP_ID_INVALID);
	*valid = valid_result;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	if (cap == 20u) proof_dropped = true;
	else if (cap == 50u) result_drops++;
	else if (cap == 41u) bypass_drops++;
	else cr_assert_eq(cap, 30u);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	cr_assert_eq(rights, 0u);
	if (cap == 51u) revocations++;
	else cr_assert_eq(cap, 21u);
	return SYSCALL_STATUS_OK;
}

syscall_status_t channel_reply(cap_call_id_t call, const void* response, size_t size, syscall_status_t status) {
	cr_assert_eq(call, 60u);
	cr_assert_eq(status, SYSCALL_STATUS_OK);
	cr_assert_eq(size, sizeof(delivered));
	cr_assert(proof_dropped);
	memcpy(&delivered, response, size);
	return reply_fails ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

static void run(void) {
	const struct registry_factory_job job = {
		.self = 10u,
		.context = 20u,
		.factory = 30u,
		.advertised_factory = 31u,
		.authority_guard = 40u,
		.bypass_guard = use_bypass ? 41u : CAP_ID_INVALID,
		.owner = 100u,
		.target = 200u,
		.rights = CAP_CALL,
		.call_id = 60u,
	};
	cr_assert_eq(registry_factory_start(&job), REGISTRY_STATUS_OK);
}

Test(registry_factory, delegates_exact_rights_and_drops_proof_before_reply) {
	run();
	cr_assert_eq(delivered.status, REGISTRY_STATUS_OK);
	cr_assert_eq(delivered.handle.capability, 51u);
	cr_assert_eq(acquisitions, 1u);
	cr_assert_eq(finishes, 1u);
	cr_assert_eq(result_drops, 1u);
}

Test(registry_factory, rejects_unverified_result) {
	valid_result = false;
	run();
	cr_assert_eq(delivered.status, REGISTRY_STATUS_DENIED);
	cr_assert_eq(delivered.handle.capability, CAP_ID_INVALID);
	cr_assert_eq(finishes, 1u);
	cr_assert_eq(result_drops, 0u);
}

Test(registry_factory, rejects_revoked_publication_during_call) {
	revoke_on_finish = true;
	run();
	cr_assert_eq(delivered.status, REGISTRY_STATUS_DENIED);
	cr_assert_eq(delivered.handle.capability, CAP_ID_INVALID);
	cr_assert_eq(result_drops, 1u);
}

Test(registry_factory, retracts_result_on_failed_reply) {
	reply_fails = true;
	run();
	cr_assert_eq(revocations, 1u);
	cr_assert_eq(result_drops, 1u);
}

Test(registry_factory, accepts_live_bypass) {
	use_bypass = true;
	run();
	cr_assert_eq(delivered.status, REGISTRY_STATUS_OK);
	cr_assert_eq(delivered.handle.capability, 51u);
	cr_assert_eq(bypass_drops, 1u);
	cr_assert_eq(revocations, 0u);
}

Test(registry_factory, rejects_bypass_revoked_before_invocation) {
	use_bypass = true;
	bypass_live = false;
	run();
	cr_assert_eq(delivered.status, REGISTRY_STATUS_DENIED);
	cr_assert_eq(delivered.handle.capability, CAP_ID_INVALID);
	cr_assert_eq(acquisitions, 0u);
	cr_assert_eq(finishes, 0u);
	cr_assert_eq(bypass_drops, 1u);
}

Test(registry_factory, rejects_bypass_revoked_during_invocation) {
	use_bypass = true;
	revoke_bypass_on_finish = true;
	run();
	cr_assert_eq(delivered.status, REGISTRY_STATUS_DENIED);
	cr_assert_eq(delivered.handle.capability, CAP_ID_INVALID);
	cr_assert_eq(finishes, 1u);
	cr_assert_eq(result_drops, 1u);
	cr_assert_eq(bypass_drops, 1u);
}

Test(registry_factory, retracts_result_when_bypass_revoked_during_delegation) {
	use_bypass = true;
	revoke_bypass_on_delegate = true;
	run();
	cr_assert_eq(delivered.status, REGISTRY_STATUS_DENIED);
	cr_assert_eq(delivered.handle.capability, CAP_ID_INVALID);
	cr_assert_eq(revocations, 1u);
	cr_assert_eq(result_drops, 1u);
	cr_assert_eq(bypass_drops, 1u);
}
