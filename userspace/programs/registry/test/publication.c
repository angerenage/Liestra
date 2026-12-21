#include <string.h>

#include <system/capability.h>
#include <system/process.h>
#include <system/signal.h>

#include <criterion/criterion.h>

#include "registry.h"
#include "shadow.h"

#define TEST_ENDPOINT 1u
#define TEST_SELF 10u
#define TEST_REGISTRY_PID 2u
#define TEST_CALLER 30u
#define TEST_FACTORY 21u
#define TEST_PUBLICATION 22u

static bool factory_valid = true;
static bool guard_valid = true;
static size_t publication_calls;
static size_t unpublish_calls;
static size_t factory_drops;
static uint64_t guard_object;
static cap_id_t guard_cap;
static cap_rights_t validated_rights;
static cap_id_t next_cap = 100u;
static const struct registry_scope_key global = {.scope = REGISTRY_SCOPE_GLOBAL};
static size_t notifications;

syscall_status_t process_validate_delegated_capability(cap_id_t self, cap_id_t capability, cap_rights_t rights,
		process_id_t delegator, cap_id_t provider, bool* out_valid) {
	cr_assert_eq(self, TEST_SELF);
	cr_assert_eq(delegator, TEST_CALLER);
	validated_rights = rights;
	cr_assert_eq(capability, TEST_FACTORY);
	cr_assert_eq(provider, CAP_ID_INVALID);
	*out_valid = factory_valid;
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
	if (capability == TEST_FACTORY) factory_drops++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object_id) {
	cr_assert_eq(endpoint, TEST_ENDPOINT);
	cr_assert_gt(object_id, REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID);
	unpublish_calls++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish_if_unused(channel_id_t endpoint, uint64_t object_id) {
	return cap_unpublish(endpoint, object_id);
}

syscall_status_t channel_reply(cap_call_id_t call, const void* response, size_t size, syscall_status_t status) {
	(void)call;
	(void)response;
	(void)size;
	(void)status;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t capability, bool* out_valid) {
	*out_valid = capability == TEST_FACTORY ? factory_valid : capability == guard_cap ? guard_valid : true;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(source, TEST_FACTORY);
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
	notifications++;
	return SYSCALL_STATUS_OK;
}

Test(registry_publication, global_advertisement_requires_global_authority) {
	cr_assert(registry_publication_allows_global(REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, REGISTRY_PUBLICATION_RIGHTS));
	cr_assert(registry_publication_allows_global(
			REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, REGISTRY_PUBLICATION_FULL_RIGHTS));
	cr_assert_not(registry_publication_allows_global(REGISTRY_SERVICE_OBJECT_ID, REGISTRY_PUBLICATION_FULL_RIGHTS));
	cr_assert_not(registry_publication_allows_global(
			REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID + 1u, REGISTRY_PUBLICATION_FULL_RIGHTS));
	cr_assert_not(registry_publication_allows_global(REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, CAP_CALL | CAP_WRITE));
	cr_assert_not(registry_publication_allows_global(REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, CAP_CALL | CAP_DERIVE));
	cr_assert_not(registry_publication_allows_global(REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID, CAP_WRITE | CAP_DERIVE));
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
			&global,
			&selector,
			TEST_FACTORY,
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
	cr_assert_eq(factory_drops, 1u);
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
	cr_assert_eq(factory_drops, 1u);
	cr_assert_eq(unpublish_calls, 2u);
}

Test(registry_publication, rejected_advertisement_reply_discards_guards) {
	struct registry_advertise_transaction* transaction;
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	cr_assert_eq(prepare(&transaction), REGISTRY_STATUS_OK);
	registry_state_advertise_finish(transaction, false);
	cr_assert_not(registry_state_contains(&selector));
	cr_assert_eq(factory_drops, 0u);
	cr_assert_eq(unpublish_calls, 2u);
}

Test(registry_publication, rejects_factory_grant_not_directly_delegated_by_owner) {
	struct registry_advertise_transaction* transaction;
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	factory_valid = false;
	cr_assert_eq(prepare(&transaction), REGISTRY_STATUS_DENIED);
	cr_assert_eq(publication_calls, 0u);
	cr_assert_not(registry_state_contains(&selector));
}

static const struct registry_protocol_query query = {.namespace_path = "system", .protocol = "test", .major = 1u};
static const struct registry_view alice = {.environment = 10u, .context = 11u};
static const struct registry_view bob = {.environment = 10u, .context = 12u};
static const struct registry_view other = {.environment = 20u, .context = 21u};
static const struct registry_scope_key local = {
	.scope = REGISTRY_SCOPE_CONTEXT,
	.view = {.environment = 10u, .context = 11u},
};
static const struct registry_scope_key environment = {
	.scope = REGISTRY_SCOPE_ENVIRONMENT,
	.view = {.environment = 10u},
};

static enum registry_status publish_scope(const struct registry_scope_key* scope, uint32_t minor) {
	struct registry_advertise_transaction* transaction = NULL;
	struct registry_service_selector versioned = selector;
	versioned.minor = minor;
	enum registry_status status = registry_state_advertise_prepare(TEST_REGISTRY_PID,
			TEST_CALLER,
			TEST_PUBLICATION,
			scope,
			&versioned,
			TEST_FACTORY,
			REGISTRY_FACTORY_RIGHTS,
			CAP_CALL,
			&transaction);
	registry_state_advertise_finish(transaction, status == REGISTRY_STATUS_OK);
	return status;
}

static uint64_t count_visible(const struct registry_view* view, uint32_t minor) {
	struct registry_protocol_query q = query;
	q.minor = minor;
	uint64_t total = 0u, returned = 0u;
	cr_assert_eq(registry_state_enumerate(view, &q, 0u, 0u, NULL, &returned, &total), REGISTRY_STATUS_OK);
	return total;
}

Test(registry_publication, context_and_environment_visibility) {
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	cr_assert_eq(publish_scope(&local, 2u), REGISTRY_STATUS_OK);
	cr_assert_eq(count_visible(&alice, 0u), 1u);
	cr_assert_eq(count_visible(&bob, 0u), 0u);
	cr_assert_eq(count_visible(&other, 0u), 0u);
	cr_assert_eq(publish_scope(&environment, 1u), REGISTRY_STATUS_OK);
	cr_assert_eq(count_visible(&alice, 0u), 1u);
	cr_assert_eq(count_visible(&bob, 0u), 1u);
	cr_assert_eq(count_visible(&other, 0u), 0u);
	cr_assert_eq(count_visible(&alice, 2u), 0u); /* no minor-version shadow */
	cr_assert_eq(publish_scope(&local, 3u), REGISTRY_STATUS_CONFLICT);
}

Test(registry_publication, late_global_publication_hides_local_without_fallback) {
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	cr_assert_eq(publish_scope(&local, 2u), REGISTRY_STATUS_OK);
	cr_assert_eq(publish_scope(&global, 0u), REGISTRY_STATUS_OK);
	cr_assert_eq(count_visible(&alice, 0u), 1u);
	cr_assert_eq(count_visible(&alice, 1u), 0u);
	struct registry_factory_job job = {.target = TEST_CALLER};
	struct registry_protocol_query q = query;
	q.minor = 1u;
	cr_assert_eq(registry_state_select(TEST_REGISTRY_PID, &alice, &q, "default", &job), REGISTRY_STATUS_NOT_FOUND);
	cr_assert_eq(registry_state_select(TEST_REGISTRY_PID, &other, &query, "default", &job), REGISTRY_STATUS_OK);
	cr_assert_eq(job.info.selector.minor, 0u);
	cr_assert_eq(job.owner, TEST_CALLER);
	cr_assert_eq(job.rights, CAP_CALL);
}

Test(registry_publication, browsing_and_watches_do_not_expose_other_contexts) {
	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	uint64_t id, counter, returned, total;
	cr_assert_eq(registry_state_watch(TEST_REGISTRY_PID, TEST_CALLER, &bob, &query, 50u, 51u, &id, &counter),
			REGISTRY_STATUS_OK);
	cr_assert_eq(notifications, 1u);
	cr_assert_eq(publish_scope(&local, 0u), REGISTRY_STATUS_OK);
	cr_assert_eq(notifications, 1u);
	cr_assert_eq(registry_state_browse(&bob, "system", 0u, 0u, NULL, &returned, &total), REGISTRY_STATUS_OK);
	cr_assert_eq(total, 0u);
	cr_assert_eq(registry_state_browse(&alice, "system", 0u, 0u, NULL, &returned, &total), REGISTRY_STATUS_OK);
	cr_assert_eq(total, 1u);
	cr_assert_eq(publish_scope(&environment, 0u), REGISTRY_STATUS_OK);
	cr_assert_eq(notifications, 2u);
}

Test(registry_publication, minor_revision_is_metadata_and_preserves_service_identity) {
	uint64_t id, counter, returned, total;
	struct registry_service_info entry;
	struct registry_browse_entry browse_entry;
	struct registry_factory_job job = {.target = TEST_CALLER};
	struct registry_protocol_query newer = query;
	struct registry_withdraw_transaction* withdrawal;

	cr_assert(registry_state_initialize(TEST_ENDPOINT, TEST_SELF));
	newer.minor = 3u;
	cr_assert_eq(registry_state_watch(TEST_REGISTRY_PID, TEST_CALLER, &alice, &newer, 50u, 51u, &id, &counter),
			REGISTRY_STATUS_OK);
	cr_assert_eq(publish_scope(&global, 2u), REGISTRY_STATUS_OK);
	cr_assert_eq(count_visible(&alice, 2u), 1u);
	cr_assert_eq(count_visible(&alice, 3u), 0u);
	cr_assert_eq(registry_state_select(TEST_REGISTRY_PID, &alice, &newer, "default", &job), REGISTRY_STATUS_NOT_FOUND);

	cr_assert_eq(publish_scope(&global, 4u), REGISTRY_STATUS_OK);
	cr_assert_eq(notifications, 3u); /* initial signal, insertion, and revision replacement */
	cr_assert_eq(registry_state_enumerate(&alice, &newer, 0u, 1u, &entry, &returned, &total), REGISTRY_STATUS_OK);
	cr_assert_eq(returned, 1u);
	cr_assert_eq(total, 1u);
	cr_assert_eq(entry.selector.major, 1u);
	cr_assert_eq(entry.selector.minor, 4u);
	cr_assert_eq(entry.rights, CAP_CALL);
	cr_assert_eq(registry_state_select(TEST_REGISTRY_PID, &alice, &newer, "default", &job), REGISTRY_STATUS_OK);
	cr_assert_eq(job.info.selector.major, 1u);
	cr_assert_eq(job.info.selector.minor, 4u);
	cr_assert_eq(registry_state_browse(&alice, "system", 0u, 1u, &browse_entry, &returned, &total), REGISTRY_STATUS_OK);
	cr_assert_eq(total, 1u);
	cr_assert_eq(returned, 1u);
	cr_assert_eq(browse_entry.major, 1u);
	cr_assert_eq(browse_entry.minor, 4u);

	cr_assert(registry_state_contains(&selector));
	cr_assert_eq(registry_state_withdraw_prepare(TEST_CALLER, &global, &selector, &withdrawal), REGISTRY_STATUS_OK);
	registry_state_withdraw_finish(withdrawal, true);
	cr_assert_eq(count_visible(&alice, 0u), 0u);
	cr_assert_eq(notifications, 4u);
}
