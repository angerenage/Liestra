#include "shadow.h"

#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/signal.h>

#include <criterion/criterion.h>

#define PID 2u
#define CALLER 30u
#define ENDPOINT 1u
#define SELF 10u

/* Lightweight capability mock. The real kernel tests cover derivation and
 * reparenting; here we exercise the catalogue's authorization and projection. */
struct grant {
	uint64_t object;
	cap_id_t parent;
	cap_rights_t rights;
	bool valid;
};
static struct grant grants[512];
static cap_id_t next_grant = 100u;
static uint8_t response[CAP_MAX_RESPONSE_SIZE];
static size_t response_size;
static syscall_status_t response_status;
static bool reject_reply;
static unsigned notifications;

static cap_id_t make_grant(uint64_t object, cap_id_t parent, cap_rights_t rights) {
	cr_assert(next_grant < sizeof(grants) / sizeof(*grants));
	cap_id_t id = next_grant++;
	grants[id] = (struct grant){.object = object, .parent = parent, .rights = rights, .valid = true};
	return id;
}

static void revoke_tree(cap_id_t cap) {
	grants[cap].valid = false;
	for (cap_id_t i = 100u; i < next_grant; i++)
		if (grants[i].valid && grants[i].parent == cap) revoke_tree(i);
}

syscall_status_t cap_publish(channel_id_t endpoint, uint64_t object, process_id_t target, cap_rights_t rights,
		cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(endpoint, ENDPOINT);
	cr_assert(target != PROCESS_PID_INVALID);
	if (parent != CAP_ID_INVALID && (!grants[parent].valid || (grants[parent].rights & CAP_DERIVE) == 0u))
		return SYSCALL_STATUS_DENIED;
	cap_id_t id = make_grant(object, parent, rights);
	if (out != NULL) *out = id;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t cap, bool* out) {
	*out = cap < next_grant && grants[cap].valid;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	(void)target;
	if (!grants[source].valid || (grants[source].rights & (rights | CAP_DELEGATE)) != (rights | CAP_DELEGATE))
		return SYSCALL_STATUS_DENIED;
	*out = make_grant(grants[source].object, source, rights);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	for (cap_id_t i = 100u; i < next_grant; i++)
		if (grants[i].parent == cap) grants[i].parent = grants[cap].parent;
	grants[cap].valid = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object) {
	cr_assert_eq(endpoint, ENDPOINT);
	for (cap_id_t i = 100u; i < next_grant; i++)
		if (grants[i].valid && grants[i].object == object) revoke_tree(i);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish_if_unused(channel_id_t endpoint, uint64_t object) {
	for (cap_id_t i = 100u; i < next_grant; i++)
		if (grants[i].valid && grants[i].object == object) return SYSCALL_STATUS_DENIED;
	return cap_unpublish(endpoint, object);
}

syscall_status_t process_validate_delegated_capability(
		cap_id_t self, cap_id_t cap, cap_rights_t rights, process_id_t caller, cap_id_t provider, bool* out) {
	(void)self;
	(void)caller;
	(void)provider;
	*out = cap < next_grant && grants[cap].valid && grants[cap].rights == rights;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_capability(cap_id_t self, cap_id_t cap, cap_rights_t rights, bool* out) {
	return process_validate_delegated_capability(self, cap, rights, 0u, CAP_ID_INVALID, out);
}

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	if (size != 0u) memcpy(response, data, size);
	response_size = size;
	response_status = status;
	return reject_reply ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

syscall_status_t signal_send(cap_id_t cap, uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint32_t flags,
		struct signal_send_response* out) {
	(void)cap;
	(void)arg0;
	(void)arg1;
	(void)arg2;
	(void)arg3;
	(void)flags;
	(void)out;
	notifications++;
	return SYSCALL_STATUS_OK;
}

static void init(void) {
	cr_assert(registry_state_initialize(ENDPOINT, SELF));
	registry_shadow_initialize(ENDPOINT, PID, SELF);
}

static const struct registry_view alice = {.environment = 10u, .context = 11u};
static const struct registry_view bob = {.environment = 10u, .context = 12u};
static const struct registry_view other = {.environment = 20u, .context = 21u};
static const struct registry_scope_key global = {.scope = REGISTRY_SCOPE_GLOBAL};
static const struct registry_scope_key env = {.scope = REGISTRY_SCOPE_ENVIRONMENT, .view = {.environment = 10u}};
static const struct registry_scope_key ctx = {
	.scope = REGISTRY_SCOPE_CONTEXT, .view = {.environment = 10u, .context = 11u}
};
static const struct registry_shadow_rule network = {
	.kind = REGISTRY_SHADOW_PROTOCOL, .namespace_path = "system", .protocol = "network"
};
static const struct registry_shadow_rule loader = {
	.kind = REGISTRY_SHADOW_PROTOCOL, .namespace_path = "system", .protocol = "loader"
};
static const struct registry_shadow_rule root = {.kind = REGISTRY_SHADOW_NAMESPACE};
static const struct registry_service_selector service = {
	.namespace_path = "system", .protocol = "network", .service = "default", .major = 1u
};
static const struct registry_service_selector loader_service = {
	.namespace_path = "system", .protocol = "loader", .service = "default", .major = 1u
};

static struct registry_shadow_cap_response create(
		const struct registry_scope_key* scope, cap_id_t anchor, cap_rights_t rights) {
	struct registry_create_shadow_request req = {
		.header = {.op = REGISTRY_OP_CREATE_SHADOW},
		.scope = scope->scope,
		.environment = scope->view.environment,
		.context = scope->view.context,
		.target = CALLER,
		.anchor = anchor
	};
	struct cap_request call = {
		.caller = CALLER,
		.object_id = REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID,
		.rights = rights,
		.request_size = sizeof(req),
		.response_capacity = sizeof(struct registry_shadow_cap_response)
	};
	(void)registry_shadow_dispatch(&call, &req);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	struct registry_shadow_cap_response result;
	cr_assert_eq(response_size, sizeof(result));
	memcpy(&result, response, sizeof(result));
	return result;
}

static cap_id_t policy(const struct registry_scope_key* scope, cap_id_t* anchor) {
	cap_id_t id = make_grant(900u + next_grant, CAP_ID_INVALID, REGISTRY_SHADOW_ANCHOR_RIGHTS);
	if (anchor != NULL) *anchor = id;
	struct registry_shadow_cap_response result = create(scope, id, REGISTRY_SHADOW_ALLOCATOR_RIGHTS);
	cr_assert_eq(result.status, REGISTRY_STATUS_OK);
	return result.capability;
}

static void invoke(cap_id_t cap, const void* req, size_t size) {
	struct cap_request call = {
		.caller = CALLER,
		.cap_id = cap,
		.object_id = grants[cap].object,
		.rights = grants[cap].rights,
		.request_size = size,
		.response_capacity = sizeof(response)
	};
	(void)registry_shadow_dispatch(&call, req);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
}

static enum registry_status modify(cap_id_t cap, uint32_t op, const struct registry_shadow_rule* rule) {
	struct registry_shadow_rule_request req = {.header = {.op = op}, .rule = *rule};
	invoke(cap, &req, sizeof(req));
	struct registry_response result;
	cr_assert_eq(response_size, sizeof(result));
	memcpy(&result, response, sizeof(result));
	return result.status;
}

static enum registry_status mode(cap_id_t cap, enum registry_shadow_mode m) {
	struct registry_shadow_mode_request req = {.header = {.op = REGISTRY_SHADOW_OP_SET_MODE}, .mode = m};
	invoke(cap, &req, sizeof(req));
	struct registry_response result;
	memcpy(&result, response, sizeof(result));
	return result.status;
}

static struct registry_shadow_cap_response derive(
		cap_id_t cap, bool bypass, const struct registry_shadow_rule* rule, cap_rights_t rights) {
	size_t size = sizeof(struct registry_shadow_derive_request) + sizeof(*rule);
	struct registry_shadow_derive_request* req = calloc(1u, size);
	cr_assert_not_null(req);
	req->header.op = bypass ? REGISTRY_SHADOW_OP_CREATE_BYPASS : REGISTRY_SHADOW_OP_DERIVE;
	req->rights = rights;
	req->count = 1u;
	req->rules[0] = *rule;
	invoke(cap, req, size);
	free(req);
	struct registry_shadow_cap_response result;
	cr_assert_eq(response_size, sizeof(result));
	memcpy(&result, response, sizeof(result));
	return result;
}

static enum registry_status advertise(
		const struct registry_scope_key* scope, const struct registry_service_selector* selector, uint32_t major) {
	struct registry_service_selector s = *selector;
	s.major = major;
	cap_id_t publication = make_grant(900u + next_grant, CAP_ID_INVALID, CAP_DERIVE);
	cap_id_t factory = make_grant(900u + next_grant, CAP_ID_INVALID, REGISTRY_FACTORY_RIGHTS);
	struct registry_advertise_transaction* tx = NULL;
	enum registry_status status = registry_state_advertise_prepare(
			PID, CALLER, publication, scope, &s, 0u, factory, CAP_CALL | CAP_DELEGATE, CAP_CALL, &tx);
	registry_state_advertise_finish(tx, status == REGISTRY_STATUS_OK);
	return status;
}

static uint64_t count(const struct registry_view* view, const char* protocol, uint32_t major) {
	struct registry_protocol_query query = {.namespace_path = "system", .major = major};
	memcpy(query.protocol, protocol, strlen(protocol) + 1u);
	uint64_t returned, total;
	cr_assert_eq(registry_state_enumerate(view, &query, 0u, 0u, NULL, &returned, &total), REGISTRY_STATUS_OK);
	return total;
}

static enum registry_status select_service(const struct registry_view* view, uint32_t major) {
	const struct registry_protocol_query query = {.namespace_path = "system", .protocol = "network", .major = major};
	struct registry_factory_job job = {.target = CALLER};
	return registry_state_select(PID, view, &query, "default", &job);
}

Test(registry_shadow, allocator_and_default_whitelist) {
	init();
	cap_id_t anchor = make_grant(900u, CAP_ID_INVALID, CAP_DERIVE);
	cr_assert_eq(create(&env, anchor, REGISTRY_PUBLICATION_RIGHTS).status, REGISTRY_STATUS_DENIED);
	cap_id_t admin = policy(&env, NULL);
	cr_assert_not(registry_shadow_allows(REGISTRY_SCOPE_ENVIRONMENT, &alice, &service));
	cr_assert_eq(advertise(&global, &service, 1u), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&env, &service, 2u), REGISTRY_STATUS_CONFLICT);
	cr_assert_eq(modify(admin, REGISTRY_SHADOW_OP_ADD_RULE, &network), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&env, &service, 2u), REGISTRY_STATUS_OK);
	cr_assert_eq(count(&alice, "network", 1u), 0u);
	cr_assert_eq(select_service(&alice, 1u), REGISTRY_STATUS_NOT_FOUND);
	cr_assert_eq(select_service(&alice, 2u), REGISTRY_STATUS_OK);
	cr_assert_eq(count(&other, "network", 1u), 1u);
}

Test(registry_shadow, blacklist_and_environment_limit) {
	init();
	cap_id_t admin = policy(&env, NULL), local = policy(&ctx, NULL);
	cr_assert_eq(modify(admin, REGISTRY_SHADOW_OP_ADD_RULE, &loader), REGISTRY_STATUS_OK);
	cr_assert_eq(mode(admin, REGISTRY_SHADOW_BLACKLIST), REGISTRY_STATUS_OK);
	cr_assert_eq(modify(local, REGISTRY_SHADOW_OP_ADD_RULE, &root), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&global, &loader_service, 1u), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&ctx, &loader_service, 2u), REGISTRY_STATUS_CONFLICT);
	cr_assert_eq(advertise(&global, &service, 1u), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&ctx, &service, 2u), REGISTRY_STATUS_OK);
	cr_assert_eq(count(&alice, "network", 1u), 0u);
	cr_assert_eq(count(&bob, "network", 1u), 1u);
}

Test(registry_shadow, derivation_and_bypass_are_attenuated) {
	init();
	cap_id_t admin = policy(&env, NULL);
	struct registry_shadow_cap_response child = derive(admin, false, &network, REGISTRY_SHADOW_FULL_RIGHTS);
	cr_assert_eq(child.status, REGISTRY_STATUS_OK);
	cr_assert_eq(modify(child.capability, REGISTRY_SHADOW_OP_ADD_RULE, &loader), REGISTRY_STATUS_DENIED);
	cr_assert_eq(mode(child.capability, REGISTRY_SHADOW_BLACKLIST), REGISTRY_STATUS_DENIED);
	cr_assert_eq(derive(child.capability, true, &root, CAP_CALL).status, REGISTRY_STATUS_DENIED);
	cr_assert_eq(modify(child.capability, REGISTRY_SHADOW_OP_ADD_RULE, &network), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&global, &loader_service, 1u), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&global, &service, 1u), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&env, &service, 2u), REGISTRY_STATUS_OK);
	struct registry_shadow_cap_response bypass = derive(child.capability, true, &network, REGISTRY_BYPASS_FULL_RIGHTS);
	cr_assert_eq(bypass.status, REGISTRY_STATUS_OK);
	struct cap_request call = {.object_id = grants[bypass.capability].object, .cap_id = bypass.capability};
	struct registry_view view = alice, wrong = other;
	cr_assert(registry_shadow_bind_view(&call, &view));
	cr_assert_not(registry_shadow_bind_view(&call, &wrong));
	cr_assert_eq(count(&view, "network", 1u), 1u);
	cr_assert_eq(count(&view, "network", 2u), 0u);
	cr_assert_eq(count(&view, "loader", 1u), 0u);
	struct registry_browse_entry entries[4];
	uint64_t returned, total;
	cr_assert_eq(registry_state_browse(&view, "system", 0u, 4u, entries, &returned, &total), REGISTRY_STATUS_OK);
	cr_assert_eq(total, 1u);
	cr_assert_str_eq(entries[0].name, "network");
}

Test(registry_shadow, policy_revocation_and_failed_reply) {
	init();
	cap_id_t anchor;
	cap_id_t admin = policy(&env, &anchor);
	cr_assert_eq(advertise(&global, &service, 1u), REGISTRY_STATUS_OK);
	reject_reply = true;
	(void)modify(admin, REGISTRY_SHADOW_OP_ADD_RULE, &network);
	reject_reply = false;
	cr_assert_not(registry_shadow_allows(REGISTRY_SCOPE_ENVIRONMENT, &alice, &service));
	cr_assert_eq(modify(admin, REGISTRY_SHADOW_OP_ADD_RULE, &network), REGISTRY_STATUS_OK);
	cr_assert_eq(advertise(&env, &service, 2u), REGISTRY_STATUS_OK);
	cap_id_t context = make_grant(900u, CAP_ID_INVALID, REGISTRY_CONTEXT_PROOF_RIGHTS);
	cap_id_t signal = make_grant(901u, CAP_ID_INVALID, CAP_SIGNAL);
	struct registry_protocol_query q = {.namespace_path = "system", .protocol = "network", .major = 1u};
	uint64_t id, counter;
	cr_assert_eq(registry_state_watch(PID, CALLER, &alice, &q, context, signal, &id, &counter), REGISTRY_STATUS_OK);
	unsigned before = notifications;
	revoke_tree(anchor);
	registry_shadow_prune();
	cr_assert_eq(notifications, before + 1u);
	cr_assert_eq(count(&alice, "network", 1u), 1u);
	cr_assert_eq(count(&alice, "network", 2u), 0u);
}

Test(registry_shadow, acquisition_retains_exact_bypass_grant) {
	init();
	cap_id_t admin = policy(&env, NULL);
	cr_assert_eq(advertise(&global, &service, 1u), REGISTRY_STATUS_OK);
	struct registry_shadow_cap_response bypass = derive(admin, true, &network, REGISTRY_BYPASS_FULL_RIGHTS);
	cr_assert_eq(bypass.status, REGISTRY_STATUS_OK);
	struct cap_request call = {.object_id = grants[bypass.capability].object, .cap_id = bypass.capability};
	struct registry_view view = alice;
	cr_assert(registry_shadow_bind_view(&call, &view));
	const struct registry_protocol_query query = {.namespace_path = "system", .protocol = "network", .major = 1u};
	struct registry_factory_job job = {.target = CALLER};
	cr_assert_eq(registry_state_select(PID, &view, &query, "default", &job), REGISTRY_STATUS_OK);
	cr_assert_neq(job.bypass_guard, CAP_ID_INVALID);
	cr_assert_eq(grants[job.bypass_guard].parent, bypass.capability);
	cr_assert_eq(grants[job.bypass_guard].rights, CAP_CALL);
	revoke_tree(bypass.capability);
	cr_assert_not(grants[job.bypass_guard].valid);
	(void)cap_drop(job.factory);
}

Test(registry_shadow, call_only_bypass_cannot_start_acquisition) {
	init();
	cap_id_t admin = policy(&env, NULL);
	cr_assert_eq(advertise(&global, &service, 1u), REGISTRY_STATUS_OK);
	struct registry_shadow_cap_response bypass = derive(admin, true, &network, CAP_CALL);
	cr_assert_eq(bypass.status, REGISTRY_STATUS_OK);
	struct cap_request call = {.object_id = grants[bypass.capability].object, .cap_id = bypass.capability};
	struct registry_view view = alice;
	cr_assert(registry_shadow_bind_view(&call, &view));
	cr_assert_eq(count(&view, "network", 1u), 1u);
	const struct registry_protocol_query query = {.namespace_path = "system", .protocol = "network", .major = 1u};
	struct registry_factory_job job = {.target = CALLER};
	cr_assert_eq(registry_state_select(PID, &view, &query, "default", &job), REGISTRY_STATUS_DENIED);
	cr_assert_eq(job.factory, CAP_ID_INVALID);
	cr_assert_eq(job.bypass_guard, CAP_ID_INVALID);
}

static void check_revoked_bypass_watch(bool reduce_rights) {
	init();
	cap_id_t admin = policy(&env, NULL);
	struct registry_shadow_cap_response bypass = derive(admin, true, &network, REGISTRY_BYPASS_FULL_RIGHTS);
	cr_assert_eq(bypass.status, REGISTRY_STATUS_OK);
	/* Keep another grant on the bypass object alive: object liveness alone
	 * must not keep the subscription authorized. */
	cap_id_t client;
	cr_assert_eq(cap_delegate(bypass.capability, CALLER, CAP_CALL | CAP_DELEGATE, &client), SYSCALL_STATUS_OK);
	struct cap_request call = {.object_id = grants[client].object, .cap_id = client};
	struct registry_view view = alice;
	cr_assert(registry_shadow_bind_view(&call, &view));
	cap_id_t context = make_grant(900u, CAP_ID_INVALID, REGISTRY_CONTEXT_PROOF_RIGHTS);
	cap_id_t signal = make_grant(901u, CAP_ID_INVALID, CAP_SIGNAL);
	struct registry_protocol_query q = {.namespace_path = "system", .protocol = "network", .major = 1u};
	uint64_t id, counter;
	cr_assert_eq(registry_state_watch(PID, CALLER, &view, &q, context, signal, &id, &counter), REGISTRY_STATUS_OK);
	unsigned before = notifications;
	if (reduce_rights) {
		grants[client].rights &= ~CAP_CALL;
		for (cap_id_t i = 100u; i < next_grant; i++)
			if (grants[i].parent == client) grants[i].rights &= ~CAP_CALL;
	}
	else revoke_tree(client);
	cr_assert(grants[bypass.capability].valid);
	registry_state_shadow_changed(&env);
	cr_assert_eq(notifications, before);
	struct registry_unwatch_transaction* tx = NULL;
	cr_assert_eq(registry_state_unwatch_prepare(CALLER, id, &tx), REGISTRY_STATUS_NOT_FOUND);
	cr_assert_null(tx);
}

Test(registry_shadow, retires_watch_when_exact_bypass_grant_is_revoked) {
	check_revoked_bypass_watch(false);
}

Test(registry_shadow, retires_watch_when_bypass_call_right_is_revoked) {
	check_revoked_bypass_watch(true);
}
