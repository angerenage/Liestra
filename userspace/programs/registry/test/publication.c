#include <string.h>

#include <system/capability.h>
#include <system/process.h>
#include <system/signal.h>

#include <criterion/criterion.h>

#include "registry.h"

#define TEST_ENDPOINT 1u
#define TEST_SELF 10u
#define TEST_REGISTRY_PID 2u
#define TEST_CALLER 30u
#define TEST_SERVICE 21u
#define TEST_PUBLICATION 22u

static bool service_valid = true;
static bool guard_valid = true;
static size_t publication_calls;
static size_t unpublish_calls;
static size_t service_drops;
static uint64_t guard_object;
static cap_id_t guard_cap;
static cap_rights_t validated_rights;
static cap_id_t next_cap = 100u;

syscall_status_t process_validate_delegated_capability(cap_id_t self, cap_id_t capability, cap_rights_t rights,
		process_id_t delegator, cap_id_t provider, bool* out_valid) {
	cr_assert_eq(self, TEST_SELF);
	cr_assert_eq(delegator, TEST_CALLER);
	validated_rights = rights;
	cr_assert_eq(capability, TEST_SERVICE);
	cr_assert_eq(provider, CAP_ID_INVALID);
	*out_valid = service_valid;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_capability(cap_id_t self, cap_id_t capability, cap_rights_t rights, bool* out_valid) {
	(void)self;
	(void)capability;
	(void)rights;
	*out_valid = true;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_publish(channel_id_t endpoint, uint64_t object_id, process_id_t target, cap_rights_t rights,
		cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(endpoint, TEST_ENDPOINT);
	cr_assert_gt(object_id, REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID);
	publication_calls++;
	cr_assert_eq(rights, CAP_READ);
	if (parent != CAP_ID_INVALID) {
		cr_assert_eq(parent, TEST_PUBLICATION);
		cr_assert_eq(target, TEST_REGISTRY_PID);
		guard_object = object_id;
		guard_cap = next_cap;
	}
	else cr_assert_eq(target, TEST_CALLER);
	if (out != NULL) *out = next_cap++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t capability) {
	if (capability == TEST_SERVICE) service_drops++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object_id) {
	cr_assert_eq(endpoint, TEST_ENDPOINT);
	cr_assert_gt(object_id, REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID);
	unpublish_calls++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t capability, bool* out_valid) {
	*out_valid = capability == TEST_SERVICE ? service_valid : capability == guard_cap ? guard_valid : true;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(source, TEST_SERVICE);
	cr_assert_eq(target, TEST_REGISTRY_PID);
	cr_assert_eq(rights, CAP_CALL);
	*out = next_cap++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t signal_send(cap_id_t capability, uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3,
		uint32_t flags, struct signal_send_response* out) {
	(void)capability;
	(void)arg0;
	(void)arg1;
	(void)arg2;
	(void)arg3;
	(void)flags;
	(void)out;
	return SYSCALL_STATUS_OK;
}

Test(registry_publication, direct_advertisement_requires_global_authority) {
	cr_assert(registry_publication_allows_direct(REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, REGISTRY_PUBLICATION_RIGHTS));
	cr_assert(registry_publication_allows_direct(
			REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, REGISTRY_PUBLICATION_FULL_RIGHTS));
	cr_assert_not(registry_publication_allows_direct(REGISTRY_SERVICE_OBJECT_ID, REGISTRY_PUBLICATION_FULL_RIGHTS));
	cr_assert_not(registry_publication_allows_direct(
			REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID + 1u, REGISTRY_PUBLICATION_FULL_RIGHTS));
	cr_assert_not(registry_publication_allows_direct(REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, CAP_CALL | CAP_WRITE));
	cr_assert_not(registry_publication_allows_direct(REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, CAP_CALL | CAP_DERIVE));
	cr_assert_not(registry_publication_allows_direct(REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, CAP_WRITE | CAP_DERIVE));
}

static const struct registry_service_selector selector = {
	.namespace_path = "system",
	.protocol = "test",
	.major = 1u,
	.service = "default",
};

static enum registry_status prepare(struct registry_advertise_transaction** out) {
	return registry_state_advertise_prepare(TEST_REGISTRY_PID,
			TEST_CALLER,
			TEST_PUBLICATION,
			&selector,
			0u,
			TEST_SERVICE,
			CAP_CALL | CAP_DELEGATE,
			CAP_CALL,
			out);
}

Test(registry_publication, global_advertisement_is_guarded_and_pruned_before_event) {
	struct registry_advertise_transaction* transaction;
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	cr_assert_eq(prepare(&transaction), REGISTRY_STATUS_OK);
	cr_assert_eq(validated_rights, CAP_CALL | CAP_DELEGATE);
	cr_assert_neq(guard_cap, CAP_ID_INVALID);
	cr_assert_not(registry_state_contains(&selector));
	registry_state_advertise_finish(transaction, true);
	cr_assert(registry_state_contains(&selector));
	guard_valid = false;
	cr_assert_not(registry_state_contains(&selector));
	cr_assert_eq(service_drops, 1u);
	cr_assert_eq(unpublish_calls, 2u);
}

Test(registry_publication, revoked_authority_event_retires_advertisement) {
	struct registry_advertise_transaction* transaction;
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	cr_assert_eq(prepare(&transaction), REGISTRY_STATUS_OK);
	registry_state_advertise_finish(transaction, true);
	const struct channel_event event = {.type = CHANNEL_EVENT_CAP_ZERO_GRANTS, .object_id = guard_object};
	registry_state_handle_channel_event(&event);
	cr_assert_not(registry_state_contains(&selector));
	cr_assert_eq(service_drops, 1u);
	cr_assert_eq(unpublish_calls, 2u);
}

Test(registry_publication, rejected_advertisement_reply_discards_guards) {
	struct registry_advertise_transaction* transaction;
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	cr_assert_eq(prepare(&transaction), REGISTRY_STATUS_OK);
	registry_state_advertise_finish(transaction, false);
	cr_assert_not(registry_state_contains(&selector));
	cr_assert_eq(service_drops, 0u);
	cr_assert_eq(unpublish_calls, 2u);
}

Test(registry_publication, rejects_service_grant_not_directly_delegated_by_owner) {
	struct registry_advertise_transaction* transaction;
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	service_valid = false;
	cr_assert_eq(prepare(&transaction), REGISTRY_STATUS_DENIED);
	cr_assert_eq(publication_calls, 0u);
	cr_assert_not(registry_state_contains(&selector));
}
