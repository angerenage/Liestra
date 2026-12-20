#include "bootstrap.h"

#include <base/process.h>
#include <base/signal.h>

#include <system/capability.h>
#include <system/signal.h>

#include <criterion/criterion.h>
#include <terminal/startup.h>

#define ENDPOINT 1u
#define TERMINAL_PID 2u
#define INIT_PID 3u
#define READY 4u
#define SERVICE 5u
#define DELEGATED 6u

enum failure { NONE, PUBLISH, DELEGATE, SEND };
static enum failure failure;
static unsigned revoked, unpublished, dropped;

syscall_status_t cap_publish(channel_id_t endpoint, uint64_t object, process_id_t target, cap_rights_t rights,
		cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(endpoint, ENDPOINT);
	cr_assert_eq(object, TERMINAL_SERVICE_OBJECT_ID);
	cr_assert_eq(target, TERMINAL_PID);
	cr_assert_eq(rights, TERMINAL_BOOTSTRAP_RIGHTS);
	cr_assert_eq(parent, CAP_ID_INVALID);
	if (failure == PUBLISH) return SYSCALL_STATUS_FAILED;
	*out = SERVICE;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(source, SERVICE);
	cr_assert_eq(target, INIT_PID);
	cr_assert_eq(rights, TERMINAL_BOOTSTRAP_RIGHTS);
	if (failure == DELEGATE) return SYSCALL_STATUS_FAILED;
	*out = DELEGATED;
	return SYSCALL_STATUS_OK;
}

syscall_status_t signal_send(cap_id_t signal, uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3,
		uint32_t flags, struct signal_send_response* response) {
	(void)response;
	cr_assert_eq(signal, READY);
	cr_assert_eq(arg0, DELEGATED);
	cr_assert_eq(arg1 | arg2 | arg3, 0u);
	cr_assert_eq(flags, SIGNAL_SEND_FLAG_NONE);
	return failure == SEND ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	cr_assert_eq(cap, DELEGATED);
	cr_assert_eq(rights, 0u);
	revoked++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object) {
	cr_assert_eq(endpoint, ENDPOINT);
	cr_assert_eq(object, TERMINAL_SERVICE_OBJECT_ID);
	unpublished++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	cr_assert_eq(cap, SERVICE);
	dropped++;
	return SYSCALL_STATUS_OK;
}

static void reset(void) {
	failure = NONE;
	revoked = unpublished = dropped = 0u;
}

Test(terminal_bootstrap, sends_direct_grant_to_init, .init = reset) {
	cap_id_t service = CAP_ID_INVALID;
	cr_assert(terminal_publish_ready(ENDPOINT, TERMINAL_PID, INIT_PID, READY, &service));
	cr_assert_eq(service, SERVICE);
	cr_assert_eq(revoked | unpublished | dropped, 0u);
}

Test(terminal_bootstrap, rolls_back_failed_startup, .init = reset) {
	for (failure = PUBLISH; failure <= SEND; failure++) {
		cap_id_t service = CAP_ID_INVALID;
		revoked = unpublished = dropped = 0u;
		cr_assert_not(terminal_publish_ready(ENDPOINT, TERMINAL_PID, INIT_PID, READY, &service));
		cr_assert_eq(service, CAP_ID_INVALID);
		cr_assert_eq(revoked, failure == SEND ? 1u : 0u);
		cr_assert_eq(unpublished, failure == PUBLISH ? 0u : 1u);
		cr_assert_eq(dropped, failure == PUBLISH ? 0u : 1u);
	}
}
