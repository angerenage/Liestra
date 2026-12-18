#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <runtime/context_manager.h>

#include <criterion/criterion.h>

#include "configuration.h"
#include "server.h"

#define ENDPOINT 1u
#define CM_ENDPOINT 2u
#define PID 10u
#define CALLER 20u
#define CM_PID 30u
#define ENVIRONMENT 5u
#define SELF 1u
#define PROVIDER 2u

/* Mock of lifetime edges, including cross-object descendants and reparenting.
 * The kernel's conditional-revocation race and teardown tests are separate. */
struct grant {
	channel_id_t endpoint;
	uint64_t object;
	cap_id_t parent;
	process_id_t target;
	cap_rights_t rights;
	bool live;
};

static struct grant grants[4096];
static cap_id_t next_grant = 100u;
static uint8_t response[CAP_MAX_RESPONSE_SIZE];
static size_t response_size;
static syscall_status_t response_status;
static bool reject_reply;
static cap_id_t last_issued, last_anchor;
static cap_id_t revoke_during_issue;
static unsigned collected, busy;
static struct identity_manager manager;
static cap_id_t public_cap, admin_cap, binder_cap;
static const char* disk_configuration;

static bool live(cap_id_t cap) {
	return cap < next_grant && grants[cap].live;
}

static cap_id_t make_grant(
		channel_id_t endpoint, uint64_t object, cap_id_t parent, process_id_t target, cap_rights_t rights) {
	cr_assert(next_grant < sizeof(grants) / sizeof(*grants));
	cap_id_t cap = next_grant++;
	grants[cap] = (struct grant){endpoint, object, parent, target, rights, true};
	return cap;
}

static void revoke_tree(cap_id_t cap) {
	if (!live(cap)) return;
	grants[cap].live = false;
	for (cap_id_t i = 100u; i < next_grant; i++)
		if (live(i) && grants[i].parent == cap) revoke_tree(i);
}

syscall_status_t cap_publish(channel_id_t endpoint, uint64_t object, process_id_t target, cap_rights_t rights,
		cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(endpoint, ENDPOINT);
	if (parent != CAP_ID_INVALID && (!live(parent) || !(grants[parent].rights & CAP_DERIVE)))
		return SYSCALL_STATUS_DENIED;
	*out = make_grant(endpoint, object, parent, target, rights);
	if (rights == (CAP_DERIVE | CAP_DELEGATE)) last_anchor = *out;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	if (!live(source) || (grants[source].rights & (rights | CAP_DELEGATE)) != (rights | CAP_DELEGATE))
		return SYSCALL_STATUS_DENIED;
	*out = make_grant(grants[source].endpoint, grants[source].object, source, target, rights);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	if (!live(cap)) return SYSCALL_STATUS_BAD_ARGUMENT;
	for (cap_id_t i = 100u; i < next_grant; i++)
		if (live(i) && grants[i].parent == cap) grants[i].parent = grants[cap].parent;
	grants[cap].live = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke_if_unused(cap_id_t cap) {
	if (!live(cap)) return SYSCALL_STATUS_BAD_ARGUMENT;
	cr_assert_eq(grants[cap].endpoint, ENDPOINT);
	for (cap_id_t i = 100u; i < next_grant; i++)
		if (live(i) && grants[i].parent == cap) {
			busy++;
			return SYSCALL_STATUS_UNAVAILABLE;
		}
	revoke_tree(cap);
	collected++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object) {
	cr_assert_eq(endpoint, ENDPOINT);
	for (cap_id_t i = 100u; i < next_grant; i++)
		if (live(i) && grants[i].endpoint == endpoint && grants[i].object == object) revoke_tree(i);
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_capability(cap_id_t self, cap_id_t cap, cap_rights_t rights, bool* out) {
	cr_assert_eq(self, SELF);
	*out = live(cap) && grants[cap].target == PID && grants[cap].rights == rights;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_delegated_capability(
		cap_id_t self, cap_id_t cap, cap_rights_t rights, process_id_t caller, cap_id_t provider, bool* out) {
	cr_assert_eq(provider, PROVIDER);
	cr_assert_eq(process_validate_capability(self, cap, rights, out), SYSCALL_STATUS_OK);
	*out = *out && grants[cap].endpoint == CM_ENDPOINT && live(grants[cap].parent) &&
	       grants[grants[cap].parent].target == caller;
	return SYSCALL_STATUS_OK;
}

syscall_status_t context_get_info(cap_id_t context, struct context_info* out) {
	if (!live(context) || grants[context].endpoint != CM_ENDPOINT ||
			(grants[context].rights & (CAP_CALL | CAP_READ)) != (CAP_CALL | CAP_READ))
		return SYSCALL_STATUS_DENIED;
	*out = (struct context_info){
		.id = grants[context].object,
		.environment_id = grants[context].object >= 1000u ? 9u : ENVIRONMENT,
		.default_rights = CONTEXT_DEFAULT_RIGHTS
	};
	return SYSCALL_STATUS_OK;
}

syscall_status_t context_issue(cap_id_t context, process_id_t manager_pid, cap_id_t parent, process_id_t target,
		cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(manager_pid, CM_PID);
	cr_assert(live(context));
	cr_assert(live(parent));
	cr_assert_eq(grants[context].rights, IDENTITY_CONTEXT_ADMIN_RIGHTS);
	cr_assert_eq(grants[parent].endpoint, ENDPOINT);
	cr_assert_eq(grants[parent].target, PID);
	cr_assert_eq(grants[parent].rights, CAP_DERIVE | CAP_DELEGATE);
	cr_assert_eq(rights & ~CONTEXT_DEFAULT_RIGHTS, 0u);
	last_issued = *out = make_grant(CM_ENDPOINT, grants[context].object, parent, target, rights);
	if (revoke_during_issue != CAP_ID_INVALID) revoke_tree(revoke_during_issue);
	return SYSCALL_STATUS_OK;
}

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	cr_assert(size <= sizeof(response));
	cr_assert_eq(data == NULL, size == 0u);
	response_size = size;
	response_status = status;
	if (size != 0u) memcpy(response, data, size);
	return reject_reply ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

static const char* dependency_configuration;
static const char* nested_configuration;

syscall_status_t identity_configuration_read_file(const char* path, uint8_t** data, size_t* size) {
	const char* yaml = (strcmp(path, "identities.yaml") == 0 || strcmp(path, "alternate.yaml") == 0)
	                           ? disk_configuration
	                   : strcmp(path, "extra.yaml") == 0  ? dependency_configuration
	                   : strcmp(path, "nested.yaml") == 0 ? nested_configuration
	                                                      : NULL;
	if (yaml == NULL) return SYSCALL_STATUS_UNAVAILABLE;
	*size = strlen(yaml);
	*data = malloc(*size);
	cr_assert_not_null(*data);
	memcpy(*data, yaml, *size);
	return SYSCALL_STATUS_OK;
}

#define USERS "users: [{uid: 1000, name: alice, primary_gid: 10, home: /home/alice, groups: [20, 60]}]\n"
#define GROUPS_PREFIX "groups:\n  - {gid: 10, name: users}\n  - {gid: 20, name: admin, member_of: [30]}\n"
#define GROUPS_SUFFIX                                                                                                  \
	"  - {gid: 40, name: virtual, member_of: [50]}\n  - {gid: 50, name: mount, contains: [70]}\n  - {gid: 60, name: "  \
	"alternate, contains: [50]}\n  - {gid: 70, name: network}\n"
#define RETIRED "retired_uids: []\nretired_gids: []\n"
#define INITIAL_POLICY                                                                                                 \
	"format_version: 1\n" USERS GROUPS_PREFIX "  - {gid: 30, name: operators, contains: [40]}\n" GROUPS_SUFFIX RETIRED
static const char initial[] = INITIAL_POLICY;
static const char including_extra[] = INITIAL_POLICY "includes: [extra.yaml]\n";
static const char no_alternate[] =
		"format_version: 1\n"
		"users: [{uid: 1000, name: alice, primary_gid: 10, home: /home/alice, groups: [20]}]\n" GROUPS_PREFIX
		"  - {gid: 30, name: operators, contains: [40]}\n" GROUPS_SUFFIX RETIRED;

static struct identity_policy* parse(const char* yaml) {
	struct identity_policy* p = NULL;
	cr_assert_eq(identity_configuration_parse((const uint8_t*)yaml, strlen(yaml), &p), SYSCALL_STATUS_OK);
	cr_assert_not_null(p);
	return p;
}

static void init(const char* yaml) {
	cr_assert_eq(identity_manager_initialize(&manager,
						 ENDPOINT,
						 PID,
						 SELF,
						 PROVIDER,
						 CM_PID,
						 ENVIRONMENT,
						 parse(yaml),
						 CALLER,
						 &public_cap,
						 &admin_cap,
						 &binder_cap),
			SYSCALL_STATUS_OK);
}

static void invoke(cap_id_t cap, const void* req, size_t size, size_t capacity) {
	cr_assert(live(cap));
	const struct cap_request call = {
		.caller = grants[cap].target,
		.object_id = grants[cap].object,
		.cap_id = cap,
		.rights = grants[cap].rights,
		.request_size = size,
		.response_capacity = capacity
	};
	identity_manager_dispatch(&manager, &call, req);
}

static cap_id_t context(context_id_t id) {
	return make_grant(CM_ENDPOINT, id, CAP_ID_INVALID, CALLER, CONTEXT_FULL_RIGHTS);
}

static cap_id_t proof(cap_id_t source, cap_rights_t rights) {
	cap_id_t out;
	cr_assert_eq(cap_delegate(source, PID, rights, &out), SYSCALL_STATUS_OK);
	return out;
}

static syscall_status_t bind(cap_id_t authority, cap_id_t source, uint32_t op, uint32_t id) {
	const struct identity_set_request req = {
		.header = {.op = op}, .context = proof(source, IDENTITY_CONTEXT_ADMIN_RIGHTS), .id = id
	};
	invoke(authority, &req, sizeof(req), 0u);
	/* A caller retracts its proof if the request was rejected. */
	if (response_status != SYSCALL_STATUS_OK) revoke_tree(req.context);
	return response_status;
}

static void bind_user(cap_id_t source, identity_uid_t uid) {
	cr_assert_eq(bind(binder_cap, source, IDENTITY_OP_SET_USER, uid), SYSCALL_STATUS_OK);
}

static void bind_group(cap_id_t source, identity_gid_t gid) {
	cr_assert_eq(bind(binder_cap, source, IDENTITY_OP_SET_GROUP, gid), SYSCALL_STATUS_OK);
}

static cap_id_t acquire(cap_id_t source, uint32_t op, identity_gid_t gid) {
	cap_id_t transferred = proof(source, IDENTITY_CONTEXT_SOURCE_RIGHTS);
	if (op == IDENTITY_OP_AUTHORIZE) {
		const struct identity_authorize_request req = {
			.header = {.op = op}, .context = transferred, .uid = IDENTITY_ID_INVALID, .gid = gid
		};
		invoke(public_cap, &req, sizeof(req), sizeof(struct identity_cap_response));
	}
	else {
		const struct identity_elevate_request req = {
			.header = {.op = op}, .source_context = transferred, .gid = gid, .rights = CONTEXT_DEFAULT_RIGHTS
		};
		invoke(public_cap, &req, sizeof(req), sizeof(struct identity_cap_response));
	}
	if (response_status != SYSCALL_STATUS_OK) {
		revoke_tree(transferred);
		return CAP_ID_INVALID;
	}
	struct identity_cap_response out;
	cr_assert_eq(response_size, sizeof(out));
	memcpy(&out, response, sizeof(out));
	return out.capability;
}

static syscall_status_t reload(const char* yaml) {
	disk_configuration = yaml;
	const struct identity_reload_request req = {.header = {.op = IDENTITY_OP_RELOAD}, .path = "identities.yaml"};
	invoke(admin_cap, &req, sizeof(req), 0u);
	return response_status;
}

static void collect(void) {
	const struct channel_event event = {.type = CHANNEL_EVENT_CAP_ZERO_GRANTS};
	identity_manager_handle_event(&manager, &event);
}

Test(identity_policy, membership_and_containment_are_distinct) {
	struct identity_policy* p = parse(initial);
	struct identity_path path;
	cr_assert(identity_policy_find_path(p, 1000u, IDENTITY_ID_INVALID, 30u, false, &path));
	cr_assert(!identity_policy_find_path(p, 1000u, IDENTITY_ID_INVALID, 50u, false, &path));
	cr_assert(identity_policy_find_path(p, 1000u, IDENTITY_ID_INVALID, 50u, true, &path));
	cr_assert_eq(path.first, 60u);
	struct identity_policy* q = parse(no_alternate);
	cr_assert(!identity_policy_path_valid(q, &path));
	cr_assert(identity_policy_find_path(q, 1000u, IDENTITY_ID_INVALID, 50u, true, &path));
	cr_assert_eq(path.count, 3u);
	free(p);
	free(q);
}

Test(identity_policy, rejects_cycles_duplicate_keys_and_missing_references) {
	const char* invalid[] = {
		"format_version: 1\nusers: []\ngroups: [{gid: 1, name: a, member_of: [2]}, {gid: 2, name: b, contains: "
		"[1]}]\n" RETIRED,
		"format_version: 1\nusers: []\nusers: []\ngroups: []\n" RETIRED,
		"format_version: 1\nusers: []\ngroups: []\n" RETIRED "---\n{}\n",
		"format_version: 1\nusers: []\ngroups: [{gid: 1, name: a, member_of: [2]}]\n" RETIRED,
	};
	for (size_t i = 0u; i < sizeof(invalid) / sizeof(*invalid); i++) {
		struct identity_policy* p = NULL;
		cr_assert_neq(
				identity_configuration_parse((const uint8_t*)invalid[i], strlen(invalid[i]), &p), SYSCALL_STATUS_OK);
		cr_assert_null(p);
	}
}

Test(identity_manager, initial_empty_policy_loads_on_reload) {
	const char empty[] = "format_version: 1\nusers: []\ngroups: []\n" RETIRED;
	init(empty);
	cr_assert_eq(manager.policy->user_count, 0u);
	cr_assert_eq(manager.policy->group_count, 0u);
	cr_assert_eq(reload(initial), SYSCALL_STATUS_OK);
	cr_assert_not_null(identity_policy_user(manager.policy, 1000u));
	cr_assert_not_null(identity_policy_group(manager.policy, 50u));
	identity_manager_destroy(&manager);
}

Test(identity_manager, group_association_is_unique_and_requires_binder) {
	init(initial);
	cap_id_t a = context(10u), b = context(20u);
	cr_assert_eq(bind(public_cap, a, IDENTITY_OP_SET_GROUP, 50u), SYSCALL_STATUS_DENIED);
	cr_assert_eq(bind(admin_cap, a, IDENTITY_OP_SET_GROUP, 50u), SYSCALL_STATUS_DENIED);
	bind_group(a, 50u);
	cr_assert_eq(bind(binder_cap, b, IDENTITY_OP_SET_GROUP, 50u), SYSCALL_STATUS_DENIED);
	bind_user(a, 1000u);
	bind_user(b, 1000u); /* UID is not unique. */
	bind_group(a, IDENTITY_ID_INVALID);
	bind_group(b, 50u);
	identity_manager_destroy(&manager);
}

Test(identity_manager, authorization_is_opaque_and_collection_preserves_foreign_descendants) {
	init(initial);
	cap_id_t source = context(10u);
	bind_user(source, 1000u);
	cap_id_t grant = acquire(source, IDENTITY_OP_AUTHORIZE, 30u);
	cr_assert(live(grant));
	cr_assert_eq(grants[grant].rights, CAP_DERIVE);
	cap_id_t anchor = last_anchor;
	cap_id_t file = make_grant(99u, 1u, grant, CALLER, CAP_READ);
	cr_assert_eq(cap_drop(grant), SYSCALL_STATUS_OK);
	cr_assert_eq(grants[file].parent, anchor);
	collect();
	cr_assert(live(anchor));
	cr_assert(live(file));
	cr_assert_eq(busy, 1u);
	cr_assert_eq(manager.authorization_count, 1u);
	cr_assert_eq(cap_drop(file), SYSCALL_STATUS_OK);
	collect();
	cr_assert(!live(anchor));
	cr_assert_eq(collected, 1u);
	cr_assert_eq(manager.authorization_count, 0u);
	identity_manager_destroy(&manager);
}

Test(identity_manager, elevation_returns_only_target_and_revokes_transitive_path) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u), network = context(30u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	bind_group(network, 70u);
	cap_id_t ordinary = acquire(source, IDENTITY_OP_AUTHORIZE, 30u);
	cr_assert(live(ordinary));
	cr_assert_eq(acquire(source, IDENTITY_OP_AUTHORIZE, 50u), CAP_ID_INVALID);
	cap_id_t first = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(first));
	cr_assert_eq(grants[first].endpoint, CM_ENDPOINT);
	cap_id_t second = acquire(first, IDENTITY_OP_ELEVATE, 70u);
	cr_assert(live(second));
	cap_id_t file = make_grant(99u, 1u, second, CALLER, CAP_READ);
	cr_assert_eq(reload(no_alternate), SYSCALL_STATUS_OK);
	cr_assert(!live(first));
	cr_assert(!live(second));
	cr_assert(!live(file));
	cr_assert(live(ordinary));
	cr_assert(live(acquire(source, IDENTITY_OP_ELEVATE, 50u)));
	identity_manager_destroy(&manager);
}

Test(identity_manager, elevation_checks_the_target_uid_and_group_path) {
	const char policy[] = "format_version: 1\n"
						  "users: [{uid: 0, name: root, primary_gid: 10, home: /root},"
						  " {uid: 1001, name: bob, primary_gid: 10, home: /home/bob}]\n"
						  "groups: [{gid: 10, name: users}, {gid: 40, name: operators, contains: [50]},"
						  " {gid: 50, name: mount}]\n" RETIRED;
	init(policy);
	cap_id_t source = context(10u), target = context(20u);
	bind_group(source, 40u);
	bind_group(target, 50u);
	cr_assert(live(acquire(source, IDENTITY_OP_ELEVATE, 50u)));
	bind_user(target, 1001u);
	cr_assert_eq(acquire(source, IDENTITY_OP_ELEVATE, 50u), CAP_ID_INVALID);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	bind_user(source, 0u);
	cr_assert_eq(acquire(source, IDENTITY_OP_ELEVATE, 50u), CAP_ID_INVALID);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	bind_user(source, IDENTITY_ID_INVALID);
	bind_user(source, 1001u);
	cr_assert(live(acquire(source, IDENTITY_OP_ELEVATE, 50u)));
	bind_group(source, IDENTITY_ID_INVALID);
	cr_assert_eq(acquire(source, IDENTITY_OP_ELEVATE, 50u), CAP_ID_INVALID);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	identity_manager_destroy(&manager);
}

Test(identity_manager, uid_binding_changes_revoke_dependent_elevations) {
	init(no_alternate);
	cap_id_t source = context(10u), target = context(20u);
	bind_group(source, 40u);
	bind_group(target, 50u);
	bind_user(source, 1000u);
	cap_id_t ordinary = acquire(source, IDENTITY_OP_AUTHORIZE, 40u);
	cap_id_t elevated = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(ordinary));
	cr_assert(live(elevated));
	cap_id_t child = make_grant(99u, 1u, elevated, CALLER, CAP_READ);
	bind_user(target, 1000u);
	cr_assert(!live(elevated));
	cr_assert(!live(child));

	elevated = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	bind_user(target, 1000u);
	cr_assert(live(elevated));
	bind_user(source, IDENTITY_ID_INVALID);
	cr_assert(!live(elevated));
	bind_user(source, 1000u);
	elevated = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(elevated));
	bind_user(target, IDENTITY_ID_INVALID);
	cr_assert(!live(elevated));
	cr_assert(live(ordinary));
	identity_manager_destroy(&manager);
}

Test(identity_manager, retracts_elevation_if_the_target_uid_proof_is_revoked_during_issue) {
	init(no_alternate);
	cap_id_t source = context(10u), target = context(20u), user_grant;
	bind_group(source, 40u);
	bind_group(target, 50u);
	bind_user(source, 1000u);
	cr_assert_eq(cap_delegate(target, CALLER, CONTEXT_FULL_RIGHTS, &user_grant), SYSCALL_STATUS_OK);
	bind_user(user_grant, 1000u);
	revoke_during_issue = user_grant;
	cr_assert_eq(acquire(source, IDENTITY_OP_ELEVATE, 50u), CAP_ID_INVALID);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	cr_assert_neq(last_issued, CAP_ID_INVALID);
	cr_assert(!live(last_issued));
	cr_assert(!live(last_anchor));
	cr_assert(live(target));
	identity_manager_destroy(&manager);
}

Test(identity_manager, source_revocation_and_target_dissociation_are_selective) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	cap_id_t delegated;
	cr_assert_eq(cap_delegate(source, CALLER, CONTEXT_DEFAULT_RIGHTS, &delegated), SYSCALL_STATUS_OK);
	cap_id_t a = acquire(delegated, IDENTITY_OP_ELEVATE, 50u);
	cap_id_t b = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(a));
	cr_assert(live(b));
	revoke_tree(delegated);
	cr_assert(!live(a));
	cr_assert(live(b));
	bind_group(target, IDENTITY_ID_INVALID);
	cr_assert(!live(b));
	cr_assert(live(target));
	cr_assert(live(source));
	identity_manager_destroy(&manager);
}

Test(identity_manager, filtered_contexts_do_not_expose_unreachable_contexts) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u), hidden = context(30u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	bind_user(hidden, 1000u);
	struct identity_list_request req = {
		.header = {.op = IDENTITY_OP_LIST_CONTEXTS}, .capacity = 8u, .filter = IDENTITY_FILTER_INIT
	};
	invoke(public_cap, &req, sizeof(req), 8u * sizeof(struct identity_context_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	req.source_context = proof(source, IDENTITY_CONTEXT_PROOF_RIGHTS);
	invoke(public_cap, &req, sizeof(req), 8u * sizeof(struct identity_context_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(response_size, 2u * sizeof(struct identity_context_info));
	req.source_context = CAP_ID_INVALID;
	invoke(admin_cap, &req, sizeof(req), 8u * sizeof(struct identity_context_info));
	cr_assert_eq(response_size, 3u * sizeof(struct identity_context_info));
	identity_manager_destroy(&manager);
}

Test(identity_manager, failed_reply_retracts_and_bad_reload_preserves_grants) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	cap_id_t a = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(a));
	cr_assert_eq(reload("invalid: true\n"), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert(live(a));
	cr_assert_eq(manager.revision, 1u);
	reject_reply = true;
	(void)acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(!live(last_issued));
	cr_assert(live(a));
	reject_reply = false;
	identity_manager_destroy(&manager);
	cr_assert(!live(a));
}

Test(identity_manager, reload_dependencies_preserve_existing_grants) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	cap_id_t elevated = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(elevated));
	dependency_configuration =
			"format_version: 1\nusers: [{uid: 1001, name: bob, primary_gid: 10, home: /home/bob, groups: [80]}]\n"
			"groups: [{gid: 80, name: extra, member_of: [50]}]\nincludes: [nested.yaml]\n" RETIRED;
	nested_configuration = "format_version: 1\nusers: []\ngroups: [{gid: 90, name: nested}]\n" RETIRED;
	cr_assert_eq(reload(including_extra), SYSCALL_STATUS_OK);
	cr_assert_not_null(identity_policy_user(manager.policy, 1000u));
	cr_assert_not_null(identity_policy_user(manager.policy, 1001u));
	cr_assert_not_null(identity_policy_group(manager.policy, 90u));
	struct identity_path path;
	cr_assert(identity_policy_find_path(manager.policy, 1001u, IDENTITY_ID_INVALID, 50u, false, &path));
	cr_assert(live(elevated));
	cr_assert_eq(reload(initial), SYSCALL_STATUS_OK);
	cr_assert_null(identity_policy_user(manager.policy, 1001u));
	cr_assert_null(identity_policy_group(manager.policy, 90u));
	cr_assert(live(elevated));
	identity_manager_destroy(&manager);
}

Test(identity_manager, system_configuration_includes_boot_identities_and_keeps_grants) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	cap_id_t elevated = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(elevated));
	dependency_configuration = initial;
	const char system[] = "format_version: 1\nincludes: [extra.yaml]\n"
						  "users: [{uid: 1001, name: bob, primary_gid: 10, home: /home/bob}]\n"
						  "groups: []\n" RETIRED;
	cr_assert_eq(reload(system), SYSCALL_STATUS_OK);
	cr_assert_not_null(identity_policy_user(manager.policy, 1000u));
	cr_assert_not_null(identity_policy_user(manager.policy, 1001u));
	cr_assert(live(elevated));
	cr_assert(live(acquire(source, IDENTITY_OP_ELEVATE, 50u)));
	identity_manager_destroy(&manager);
}

Test(identity_manager, invalid_dependencies_leave_policy_and_grants_untouched) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	cap_id_t elevated = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	dependency_configuration = "format_version: 1\nusers: []\ngroups: []\nincludes: [identities.yaml]\n" RETIRED;
	cr_assert_eq(reload(including_extra), SYSCALL_STATUS_BAD_ARGUMENT);
	dependency_configuration = "format_version: 1\nusers: []\ngroups: []\nincludes: [missing.yaml]\n" RETIRED;
	cr_assert_eq(reload(including_extra), SYSCALL_STATUS_UNAVAILABLE);
	dependency_configuration = "format_version: 1\nusers: []\ngroups: [{gid: 10, name: duplicate}]\n" RETIRED;
	cr_assert_eq(reload(including_extra), SYSCALL_STATUS_BAD_ARGUMENT);
	dependency_configuration = "format_version: 1\nusers: []\ngroups: []\nincludes: [../escape]\n" RETIRED;
	cr_assert_eq(reload(including_extra), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(manager.revision, 1u);
	cr_assert(live(elevated));
	identity_manager_destroy(&manager);
}

Test(identity_manager, reload_uses_requested_path_and_rejects_malformed_requests) {
	init(initial);
	disk_configuration = initial;
	struct identity_reload_request req = {.header = {.op = IDENTITY_OP_RELOAD}, .path = "alternate.yaml"};
	invoke(admin_cap, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(manager.revision, 2u);
	strcpy(req.path, "../identities.yaml");
	invoke(admin_cap, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_BAD_ARGUMENT);
	memset(req.path, 'a', sizeof(req.path));
	invoke(admin_cap, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_BAD_ARGUMENT);
	strcpy(req.path, "alternate.yaml");
	invoke(public_cap, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(manager.revision, 2u);
	identity_manager_destroy(&manager);
}

Test(identity_manager, removing_group_clears_binding_and_revokes_its_paths) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	cap_id_t elevated = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(elevated));
	cap_id_t resource = acquire(elevated, IDENTITY_OP_AUTHORIZE, 50u);
	cr_assert(live(resource));
	const char removed[] =
			"format_version: 1\n" USERS GROUPS_PREFIX "  - {gid: 30, name: operators, contains: [40]}\n"
			"  - {gid: 40, name: virtual}\n  - {gid: 60, name: alternate}\n  - {gid: 70, name: network}\n"
			"retired_uids: []\nretired_gids: []\n";
	cr_assert_eq(reload(removed), SYSCALL_STATUS_OK);
	cr_assert(!live(elevated));
	cr_assert(!live(resource));
	cr_assert(live(target));
	cr_assert_eq(acquire(source, IDENTITY_OP_ELEVATE, 50u), CAP_ID_INVALID);
	cr_assert_eq(reload(initial), SYSCALL_STATUS_OK);
	cr_assert_not_null(identity_policy_group(manager.policy, 50u));
	cr_assert(!live(elevated));
	identity_manager_destroy(&manager);
}

Test(identity_manager, renaming_group_preserves_live_path_and_filters_by_name) {
	init(initial);
	cap_id_t source = context(10u), target = context(20u);
	bind_user(source, 1000u);
	bind_group(target, 50u);
	cap_id_t elevated = acquire(source, IDENTITY_OP_ELEVATE, 50u);
	cr_assert(live(elevated));
	char renamed[sizeof(initial)];
	memcpy(renamed, initial, sizeof(initial));
	char* name = strstr(renamed, "name: mount");
	cr_assert_not_null(name);
	memcpy(name + strlen("name: "), "disks", 5u);
	cr_assert_eq(reload(renamed), SYSCALL_STATUS_OK);
	cr_assert(live(elevated));
	struct identity_list_request req = {
		.header = {.op = IDENTITY_OP_LIST_GROUPS}, .capacity = 1u, .filter = IDENTITY_FILTER_INIT
	};
	memcpy(req.filter.name, "disks", sizeof("disks"));
	invoke(public_cap, &req, sizeof(req), sizeof(struct identity_group_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(response_size, sizeof(struct identity_group_info));
	struct identity_group_info g;
	memcpy(&g, response, sizeof(g));
	cr_assert_eq(g.gid, 50u);
	identity_manager_destroy(&manager);
}

Test(identity_manager, missing_group_returns_empty_successful_reply) {
	init(initial);
	struct identity_list_request req = {
		.header = {.op = IDENTITY_OP_LIST_GROUPS},
		.capacity = 1u,
		.filter = IDENTITY_FILTER_INIT,
	};
	memcpy(req.filter.name, "missing", sizeof("missing"));
	invoke(public_cap, &req, sizeof(req), sizeof(struct identity_group_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(response_size, 0u);
	identity_manager_destroy(&manager);
}
