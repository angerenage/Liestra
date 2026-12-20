#include "server.h"

#include <setjmp.h>
#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <system/thread.h>
#include <runtime/context_manager.h>
#include <runtime/identity_manager.h>

#include <criterion/criterion.h>

#define SESSION_ENDPOINT 1u
#define MANAGER_PID 10u
#define OPENER_PID 20u
#define SESSION_PROCESS 30u
#define OUTSIDE_PROCESS 40u
#define SECOND_SESSION_PROCESS 41u
#define SELF_CAP 1u
#define CONTEXT_MANAGER_PID 50u
#define ENVIRONMENT_CAP 60u
#define ENVIRONMENT_DOMAIN_CAP 61u
#define IDENTITY_BINDER_CAP 62u
#define IDENTITY_MANAGER_PID 70u
#define CONTEXT_ENDPOINT 80u
#define IDENTITY_ENDPOINT 81u
#define DOMAIN_ENDPOINT 82u
#define FRONTEND_ENDPOINT 83u

enum creation_failure {
	FAIL_NONE = 0u,
	FAIL_FRONTEND,
	FAIL_CREATE_CONTEXT,
	FAIL_CONTEXT_INFO,
	FAIL_BIND_USER,
	FAIL_AUTHORIZE,
	FAIL_CREATE_DOMAIN,
	FAIL_DOMAIN_INFO,
	FAIL_PUBLISH_SESSION,
	FAIL_SESSION_GUARD,
	FAIL_ISSUE_CONTEXT,
	FAIL_DOMAIN_ANCHOR,
	FAIL_DOMAIN_GRANT,
};

struct grant {
	uint64_t endpoint;
	uint64_t object;
	cap_id_t parent;
	process_id_t target;
	cap_rights_t rights;
	bool live;
};
static struct grant grants[4096];
static cap_id_t next_cap;
static struct session_manager manager;
static struct session_credentials credentials;
static cap_id_t manager_cap, auth_cap, frontend, last_context, last_domain;
static enum creation_failure failure;
static unsigned terminations, authentications;
static bool bindings[4096];
static bool reject_reply, defer_worker, defer_cleanup_worker, fail_termination_once, close_during_auth;
static bool fail_context_revoke, fail_context_validity, fail_spawn_once, reenter_frontend_drop;
static syscall_status_t reentrant_open_status;
static unsigned frontend_drop_failures;
static cap_id_t session_guard;
static cap_id_t validity_error_cap;
static cap_id_t client_domain, client_session, alternate_domain, authenticated_frontend;
static jmp_buf worker_return[SESSION_MAX_WORKERS + 1u];
static size_t worker_depth;
static syscall_status_t response_status;
static size_t response_size;
static union {
	struct session_open_response open;
	struct session_info info[32];
} response;
static identity_uid_t authenticated_uid;
static process_id_t authenticated_caller;
static enum session_frontend_purpose authenticated_purpose;

static bool grant_live(cap_id_t cap) {
	return cap < next_cap && grants[cap].live;
}

static cap_id_t make_grant(uint64_t ep, uint64_t object, cap_id_t parent, process_id_t target, cap_rights_t rights) {
	cr_assert_lt(next_cap, 4096u);
	cap_id_t id = next_cap++;
	grants[id] = (struct grant){ep, object, parent, target, rights, true};
	return id;
}

static void revoke_tree(cap_id_t cap) {
	if (!grant_live(cap)) return;
	grants[cap].live = false;
	bindings[cap] = false;
	for (cap_id_t i = 100u; i < next_cap; i++)
		if (grant_live(i) && grants[i].parent == cap) revoke_tree(i);
}

static bool binding_exists(void) {
	for (cap_id_t cap = 100u; cap < next_cap; cap++)
		if (bindings[cap]) return true;
	return false;
}

syscall_status_t cap_publish(
		channel_id_t ep, uint64_t object, process_id_t target, cap_rights_t rights, cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(ep, SESSION_ENDPOINT);
	if (object != SESSION_MANAGER_OBJECT_ID) {
		if (failure == FAIL_PUBLISH_SESSION) return SYSCALL_STATUS_FAILED;
		cr_assert(grant_live(parent));
		cr_assert_eq(grants[parent].endpoint, IDENTITY_ENDPOINT);
		cr_assert_eq(grants[parent].rights, CAP_DERIVE);
	}
	*out = make_grant(ep, object, parent, target, rights);
	if (object != SESSION_MANAGER_OBJECT_ID) session_guard = *out;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert(grant_live(source));
	if ((grants[source].endpoint == SESSION_ENDPOINT && failure == FAIL_SESSION_GUARD) ||
			(grants[source].endpoint == DOMAIN_ENDPOINT && target == MANAGER_PID && failure == FAIL_DOMAIN_ANCHOR) ||
			(grants[source].endpoint == DOMAIN_ENDPOINT && target == OPENER_PID && failure == FAIL_DOMAIN_GRANT))
		return SYSCALL_STATUS_FAILED;
	cr_assert_eq(grants[source].rights & (rights | CAP_DELEGATE), rights | CAP_DELEGATE);
	if (grants[source].endpoint == DOMAIN_ENDPOINT && target == OPENER_PID) cr_assert_eq(rights, SESSION_DOMAIN_RIGHTS);
	*out = make_grant(grants[source].endpoint, grants[source].object, source, target, rights);
	if (grants[source].endpoint == SESSION_ENDPOINT && target == OPENER_PID) client_session = *out;
	if (grants[source].endpoint == DOMAIN_ENDPOINT && target == OPENER_PID) client_domain = *out;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	if (cap == frontend && reenter_frontend_drop) {
		reenter_frontend_drop = false;
		struct session_open_request request = {
			.header = {.op = SESSION_MANAGER_OP_OPEN}, .uid = 1000u, .frontend = frontend
		};
		struct cap_request call = {
			.call_id = 3u,
			.caller = OPENER_PID,
			.cap_id = manager_cap,
			.object_id = SESSION_MANAGER_OBJECT_ID,
			.rights = grants[manager_cap].rights,
			.request_size = sizeof(request),
			.response_capacity = sizeof(struct session_open_response),
		};
		session_manager_dispatch(&manager, &call, &request);
		reentrant_open_status = response_status;
	}
	if (cap == frontend && frontend_drop_failures != 0u) {
		frontend_drop_failures--;
		return SYSCALL_STATUS_FAILED;
	}
	if (!grant_live(cap)) return SYSCALL_STATUS_BAD_ARGUMENT;
	for (cap_id_t i = 100u; i < next_cap; i++)
		if (grant_live(i) && grants[i].parent == cap) grants[i].parent = grants[cap].parent;
	grants[cap].live = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	(void)rights;
	if (cap == last_context && fail_context_revoke) return SYSCALL_STATUS_FAILED;
	revoke_tree(cap);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t ep, uint64_t object) {
	for (cap_id_t i = 100u; i < next_cap; i++)
		if (grant_live(i) && grants[i].endpoint == ep && grants[i].object == object) revoke_tree(i);
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t cap, bool* out) {
	if ((cap == last_context && fail_context_validity) || cap == validity_error_cap) return SYSCALL_STATUS_FAILED;
	*out = grant_live(cap);
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_delegated_capability(
		cap_id_t self, cap_id_t cap, cap_rights_t rights, process_id_t caller, cap_id_t provider, bool* out) {
	cr_assert_eq(self, SELF_CAP);
	cr_assert_eq(provider, CAP_ID_INVALID);
	*out = grant_live(cap) && grants[cap].target == MANAGER_PID && grants[cap].rights == rights &&
	       grant_live(grants[cap].parent) && grants[grants[cap].parent].target == caller;
	return SYSCALL_STATUS_OK;
}

syscall_status_t environment_create_context(
		cap_id_t env, const char* name, cap_rights_t rights, cap_id_t* out, cap_id_t* shadow) {
	cr_assert_eq(env, ENVIRONMENT_CAP);
	cr_assert_null(name);
	cr_assert_eq(rights, CONTEXT_DEFAULT_RIGHTS);
	if (failure == FAIL_CREATE_CONTEXT) return SYSCALL_STATUS_FAILED;
	last_context = *out =
			make_grant(CONTEXT_ENDPOINT, next_cap + 1000u, CAP_ID_INVALID, MANAGER_PID, CONTEXT_FULL_RIGHTS);
	*shadow = make_grant(CONTEXT_ENDPOINT, next_cap + 2000u, *out, MANAGER_PID, CAP_CALL);
	return SYSCALL_STATUS_OK;
}

syscall_status_t context_get_info(cap_id_t context, struct context_info* out) {
	if (failure == FAIL_CONTEXT_INFO) return SYSCALL_STATUS_FAILED;
	*out = (struct context_info){.id = grants[context].object, .environment_id = 9u};
	return SYSCALL_STATUS_OK;
}

syscall_status_t identity_set_user(cap_id_t binder, cap_id_t context, identity_uid_t uid) {
	cr_assert_eq(binder, IDENTITY_BINDER_CAP);
	cr_assert_eq(context, last_context);
	cr_assert_eq(uid, 1000u);
	/* Includes a committed binding whose reply was lost. */
	bindings[context] = true;
	return failure == FAIL_BIND_USER ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

syscall_status_t identity_authorize(
		cap_id_t binder, cap_id_t context, identity_uid_t uid, identity_gid_t gid, cap_id_t* out) {
	cr_assert_eq(binder, IDENTITY_BINDER_CAP);
	cr_assert(bindings[context]);
	cr_assert_eq(uid, 1000u);
	cr_assert_eq(gid, IDENTITY_ID_INVALID);
	if (failure == FAIL_AUTHORIZE) return SYSCALL_STATUS_FAILED;
	*out = make_grant(IDENTITY_ENDPOINT, 123u, context, MANAGER_PID, CAP_DERIVE);
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_create(cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(parent, ENVIRONMENT_DOMAIN_CAP);
	if (failure == FAIL_CREATE_DOMAIN) return SYSCALL_STATUS_FAILED;
	last_domain = *out =
			make_grant(DOMAIN_ENDPOINT, next_cap + 3000u, CAP_ID_INVALID, MANAGER_PID, PROCESS_DOMAIN_FULL_RIGHTS);
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_get_info(cap_id_t cap, struct process_domain_info* out) {
	if (failure == FAIL_DOMAIN_INFO) return SYSCALL_STATUS_FAILED;
	*out = (struct process_domain_info){.id = grants[cap].object, .state = PROCESS_DOMAIN_ACTIVE};
	return SYSCALL_STATUS_OK;
}

syscall_status_t context_issue(cap_id_t context, process_id_t cm_pid, cap_id_t parent, process_id_t target,
		cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(context, last_context);
	cr_assert_eq(cm_pid, CONTEXT_MANAGER_PID);
	cr_assert_eq(rights, CONTEXT_DEFAULT_RIGHTS);
	cr_assert(grant_live(parent));
	cr_assert_eq(grants[parent].target, MANAGER_PID);
	/* The client SESSION and ordinary context share the internal anchor. */
	cr_assert_eq(grants[parent].endpoint, SESSION_ENDPOINT);
	cr_assert_eq(grants[client_session].parent, parent);
	cr_assert_eq(grants[client_session].target, OPENER_PID);
	if (failure == FAIL_ISSUE_CONTEXT) return SYSCALL_STATUS_FAILED;
	*out = make_grant(CONTEXT_ENDPOINT, grants[context].object, parent, target, rights);
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_terminate(cap_id_t cap, uintptr_t code) {
	cr_assert_eq(code, PROCESS_EXIT_SUCCESS);
	cr_assert(grant_live(cap));
	terminations++;
	if (fail_termination_once) {
		fail_termination_once = false;
		cr_assert_not(grant_live(client_domain));
		return SYSCALL_STATUS_FAILED;
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_list_processes(cap_id_t cap, bool recursive, size_t offset,
		struct process_domain_process_info* out, size_t capacity, size_t* returned) {
	cr_assert(recursive);
	cr_assert_gt(capacity, 0u);
	*returned = 0u;
	if (!grant_live(cap)) return SYSCALL_STATUS_FAILED;
	if (offset == 0u) {
		out[0] = (struct process_domain_process_info){
			.pid = cap == alternate_domain ? SECOND_SESSION_PROCESS : SESSION_PROCESS
		};
		*returned = 1u;
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t session_credentials_verify(const struct session_credentials* c, cap_id_t front, identity_uid_t uid,
		process_id_t caller, enum session_frontend_purpose purpose) {
	cr_assert_eq(c, &credentials);
	cr_assert(grant_live(front));
	authentications++;
	authenticated_frontend = front;
	authenticated_uid = uid;
	authenticated_caller = caller;
	authenticated_purpose = purpose;
	if (purpose == SESSION_FRONTEND_OPEN && failure == FAIL_FRONTEND) return SYSCALL_STATUS_DENIED;
	if (purpose == SESSION_FRONTEND_AUTHENTICATE && close_during_auth) {
		struct session_request_header close = {.op = SESSION_OP_CLOSE};
		struct cap_request call = {
			.caller = OPENER_PID,
			.call_id = 2u,
			.cap_id = client_session,
			.object_id = grants[client_session].object,
			.rights = grants[client_session].rights,
			.request_size = sizeof(close)
		};
		session_manager_dispatch(&manager, &call, &close);
	}
	return SYSCALL_STATUS_OK;
}

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	response_status = status;
	response_size = size;
	if (size != 0u) {
		cr_assert_leq(size, sizeof(response));
		memcpy(&response, data, size);
	}
	return reject_reply && size != 0u ? SYSCALL_STATUS_UNAVAILABLE : SYSCALL_STATUS_OK;
}

syscall_status_t process_kill(cap_id_t cap, uintptr_t code) {
	(void)cap;
	(void)code;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_spawn_detached_thread(
		cap_id_t self, uintptr_t entry, const void* arg, size_t size, const char* name, size_t length) {
	(void)size;
	(void)name;
	(void)length;
	cr_assert_eq(self, SELF_CAP);
	if (fail_spawn_once && !manager.cleanup_worker) {
		fail_spawn_once = false;
		return SYSCALL_STATUS_FAILED;
	}
	if (defer_worker || (defer_cleanup_worker && manager.cleanup_worker)) return SYSCALL_STATUS_OK;
	cr_assert_lt(worker_depth, SESSION_MAX_WORKERS + 1u);
	size_t depth = worker_depth++;
	if (setjmp(worker_return[depth]) == 0) ((void (*)(const void*))entry)(arg);
	worker_depth--;
	return SYSCALL_STATUS_OK;
}

_Noreturn void thread_exit(uintptr_t code) {
	cr_assert_eq(code, 0u);
	cr_assert_gt(worker_depth, 0u);
	longjmp(worker_return[worker_depth - 1u], 1);
}

static void setup(void) {
	memset(grants, 0, sizeof(grants));
	memset(bindings, 0, sizeof(bindings));
	memset(&manager, 0, sizeof(manager));
	next_cap = 100u;
	failure = FAIL_NONE;
	terminations = authentications = frontend_drop_failures = 0u;
	worker_depth = 0u;
	reject_reply = defer_worker = defer_cleanup_worker = fail_termination_once = false;
	close_during_auth = fail_context_revoke = fail_context_validity = fail_spawn_once = false;
	reenter_frontend_drop = false;
	reentrant_open_status = SYSCALL_STATUS_OK;
	client_domain = client_session = alternate_domain = authenticated_frontend = CAP_ID_INVALID;
	session_guard = validity_error_cap = CAP_ID_INVALID;
	last_context = last_domain = CAP_ID_INVALID;
	cr_assert_eq(session_manager_initialize(&manager,
						 SESSION_ENDPOINT,
						 MANAGER_PID,
						 SELF_CAP,
						 CONTEXT_MANAGER_PID,
						 IDENTITY_MANAGER_PID,
						 ENVIRONMENT_CAP,
						 ENVIRONMENT_DOMAIN_CAP,
						 IDENTITY_BINDER_CAP,
						 9u,
						 &credentials,
						 OPENER_PID,
						 &manager_cap),
			SYSCALL_STATUS_OK);
	auth_cap = make_grant(SESSION_ENDPOINT,
			SESSION_MANAGER_OBJECT_ID,
			manager_cap,
			IDENTITY_MANAGER_PID,
			SESSION_AUTHENTICATOR_RIGHTS);
	cap_id_t source = make_grant(FRONTEND_ENDPOINT, 1u, CAP_ID_INVALID, OPENER_PID, CAP_CALL | CAP_DELEGATE);
	frontend = make_grant(FRONTEND_ENDPOINT, 1u, source, MANAGER_PID, SESSION_FRONTEND_RIGHTS);
}

static void invoke(cap_id_t cap, process_id_t caller, const void* req, size_t size, size_t capacity) {
	response_status = SYSCALL_STATUS_FAILED;
	response_size = 0u;
	struct cap_request call = {
		.caller = caller,
		.call_id = 1u,
		.cap_id = cap,
		.object_id = grants[cap].object,
		.rights = grants[cap].rights,
		.request_size = size,
		.response_capacity = capacity
	};
	session_manager_dispatch(&manager, &call, req);
}

static struct session_open_response open_session(void) {
	struct session_open_request req = {.header = {.op = SESSION_MANAGER_OP_OPEN}, .uid = 1000u, .frontend = frontend};
	invoke(manager_cap, OPENER_PID, &req, sizeof(req), sizeof(response.open));
	client_session = response.open.session;
	return response.open;
}

Test(session_server, bootstrap_requires_an_active_child_of_the_environment_domain) {
	struct environment_info environment = {.id = 9u, .domain_id = 100u};
	struct process_domain_info domain = {.id = 101u, .parent_id = 100u, .state = PROCESS_DOMAIN_ACTIVE};
	cr_assert(session_manager_valid_domain(&environment, &domain));
	domain.parent_id = 99u;
	cr_assert_not(session_manager_valid_domain(&environment, &domain));
	domain.parent_id = 100u;
	domain.id = 100u;
	cr_assert_not(session_manager_valid_domain(&environment, &domain));
	domain.id = 101u;
	domain.state = PROCESS_DOMAIN_TERMINATING;
	cr_assert_not(session_manager_valid_domain(&environment, &domain));
	domain.state = PROCESS_DOMAIN_ACTIVE;
	environment.domain_id = PROCESS_DOMAIN_ID_INVALID;
	cr_assert_not(session_manager_valid_domain(&environment, &domain));
}

Test(session_server, open_builds_authority_tree_and_close_terminates_domain) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(manager.session_count, 1u);
	cr_assert(grant_live(created.session));
	cr_assert(grant_live(created.context));
	cr_assert(grant_live(created.domain));
	cr_assert_eq(grants[created.session].rights, SESSION_CLIENT_RIGHTS);
	cr_assert_eq(grants[created.session].rights & (CAP_DERIVE | CAP_REVOKE | CAP_MANAGE), 0u);
	cr_assert_eq(grants[created.domain].rights, SESSION_DOMAIN_RIGHTS);
	cr_assert_eq(grants[created.domain].rights & (CAP_DESTROY | CAP_MANAGE | CAP_REVOKE | CAP_ALLOCATE), 0u);
	struct session_request_header info = {.op = SESSION_OP_GET_INFO};
	invoke(created.session, OPENER_PID, &info, sizeof(info), sizeof(struct session_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(response.info[0].uid, 1000u);
	cr_assert_eq(response.info[0].environment, 9u);
	struct session_request_header close = {.op = SESSION_OP_CLOSE};
	invoke(created.session, OPENER_PID, &close, sizeof(close), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(manager.session_count, 0u);
	cr_assert_eq(terminations, 1u);
	cr_assert_not(binding_exists());
	cr_assert_not(grant_live(created.session));
	cr_assert_not(grant_live(created.context));
	cr_assert_not(grant_live(created.domain));
}

Test(session_server, revoked_session_is_collected_with_domain_and_uid_binding) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	revoke_tree(session_guard);
	struct channel_event event = {.type = CHANNEL_EVENT_CAP_ZERO_GRANTS, .object_id = 2u};
	session_manager_handle_event(&manager, &event);
	cr_assert_eq(manager.session_count, 0u);
	cr_assert_eq(terminations, 1u);
	cr_assert_not(binding_exists());
	cr_assert_not(grant_live(created.context));
	cr_assert_not(grant_live(created.domain));
}

Test(session_server, each_failed_open_operation_rolls_back) {
	const enum creation_failure failures[] = {
		FAIL_FRONTEND,
		FAIL_CREATE_CONTEXT,
		FAIL_CONTEXT_INFO,
		FAIL_BIND_USER,
		FAIL_AUTHORIZE,
		FAIL_CREATE_DOMAIN,
		FAIL_DOMAIN_INFO,
		FAIL_PUBLISH_SESSION,
		FAIL_SESSION_GUARD,
		FAIL_ISSUE_CONTEXT,
		FAIL_DOMAIN_ANCHOR,
		FAIL_DOMAIN_GRANT,
	};

	for (size_t i = 0u; i < sizeof(failures) / sizeof(*failures); i++) {
		setup();
		failure = failures[i];
		(void)open_session();
		cr_assert_neq(response_status, SYSCALL_STATUS_OK, "failure point %u", (unsigned)failure);
		cr_assert_eq(manager.session_count, 0u, "failure point %u", (unsigned)failure);
		cr_assert_not(binding_exists(), "failure point %u", (unsigned)failure);
		if (last_domain != CAP_ID_INVALID) {
			cr_assert_eq(terminations, 1u);
			cr_assert_not(grant_live(last_domain));
		}
		if (last_context != CAP_ID_INVALID) cr_assert_not(grant_live(last_context));
	}
}

Test(session_server, failed_open_reply_revokes_all_grants) {
	setup();
	reject_reply = true;
	struct session_open_response created = open_session();
	cr_assert_eq(manager.session_count, 0u);
	cr_assert_eq(terminations, 1u);
	cr_assert_not(binding_exists());
	cr_assert_not(grant_live(created.session));
	cr_assert_not(grant_live(created.context));
	cr_assert_not(grant_live(created.domain));
}

Test(session_server, authenticates_target_via_callers_session_frontend) {
	setup();
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	struct session_authenticate_request req = {
		.header = {.op = SESSION_MANAGER_OP_AUTHENTICATE}, .uid = 2000u, .requester = SESSION_PROCESS
	};
	invoke(auth_cap, IDENTITY_MANAGER_PID, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(authentications, 2u);
	cr_assert_eq(authenticated_uid, 2000u);
	cr_assert_eq(authenticated_caller, SESSION_PROCESS);
	cr_assert_eq(authenticated_purpose, SESSION_FRONTEND_AUTHENTICATE);
	req.requester = OUTSIDE_PROCESS;
	invoke(auth_cap, IDENTITY_MANAGER_PID, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(authentications, 2u);
}

Test(session_server, rights_and_worker_admission_are_bounded) {
	setup();
	struct session_authenticate_request req = {
		.header = {.op = SESSION_MANAGER_OP_AUTHENTICATE}, .uid = 1000u, .requester = SESSION_PROCESS
	};
	cap_rights_t saved = grants[auth_cap].rights;
	grants[auth_cap].rights = SESSION_MANAGER_CLIENT_RIGHTS;
	invoke(auth_cap, IDENTITY_MANAGER_PID, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	grants[auth_cap].rights = saved;
	defer_worker = true;
	for (unsigned i = 0u; i < SESSION_MAX_WORKERS; i++) invoke(auth_cap, IDENTITY_MANAGER_PID, &req, sizeof(req), 0u);
	cr_assert_eq(manager.workers, SESSION_MAX_WORKERS);
	invoke(auth_cap, IDENTITY_MANAGER_PID, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(manager.workers, SESSION_MAX_WORKERS);
}

syscall_status_t sleep_ms(size_t ms) {
	(void)ms;
	return SYSCALL_STATUS_OK;
}

Test(session_server, failed_termination_withdraws_client_authority_and_retries) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	fail_termination_once = true;
	struct session_request_header close = {.op = SESSION_OP_CLOSE};
	invoke(created.session, OPENER_PID, &close, sizeof(close), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_FAILED);
	cr_assert_eq(terminations, 2u);
	cr_assert_eq(manager.cleanup_count, 0u);
	cr_assert_not(grant_live(created.domain));
	cr_assert_not(grant_live(last_domain));
	cr_assert_not(binding_exists());
}

Test(session_server, close_during_frontend_callback_denies_authentication) {
	setup();
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	close_during_auth = true;
	struct session_authenticate_request req = {
		.header = {.op = SESSION_MANAGER_OP_AUTHENTICATE}, .uid = 2000u, .requester = SESSION_PROCESS
	};
	invoke(auth_cap, IDENTITY_MANAGER_PID, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(manager.session_count, 0u);
	cr_assert_eq(terminations, 1u);
}

Test(session_server, separate_domains_route_to_their_own_frontends) {
	setup();
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cap_id_t first_frontend = frontend;
	cap_id_t source = make_grant(FRONTEND_ENDPOINT, 2u, CAP_ID_INVALID, OPENER_PID, CAP_CALL | CAP_DELEGATE);
	frontend = make_grant(FRONTEND_ENDPOINT, 2u, source, MANAGER_PID, SESSION_FRONTEND_RIGHTS);
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	alternate_domain = last_domain;
	struct session_authenticate_request req = {
		.header = {.op = SESSION_MANAGER_OP_AUTHENTICATE}, .uid = 2000u, .requester = SESSION_PROCESS
	};
	invoke(auth_cap, IDENTITY_MANAGER_PID, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(authenticated_frontend, first_frontend);
	req.requester = SECOND_SESSION_PROCESS;
	invoke(auth_cap, IDENTITY_MANAGER_PID, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(authenticated_frontend, frontend);
}

Test(session_server, rejects_untrusted_frontend_and_enforces_session_rights) {
	setup();
	struct session_open_request req = {.header = {.op = SESSION_MANAGER_OP_OPEN}, .uid = 1000u, .frontend = frontend};
	grants[frontend].rights |= CAP_DELEGATE;
	invoke(manager_cap, OPENER_PID, &req, sizeof(req), sizeof(response.open));
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(authentications, 0u);
	grants[frontend].rights = SESSION_FRONTEND_RIGHTS;
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	struct session_request_header info = {.op = SESSION_OP_GET_INFO};
	cap_rights_t original = grants[created.session].rights;
	grants[created.session].rights = CAP_CALL;
	invoke(created.session, OPENER_PID, &info, sizeof(info), sizeof(struct session_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	struct session_request_header close = {.op = SESSION_OP_CLOSE};
	invoke(created.session, OPENER_PID, &close, sizeof(close), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(manager.session_count, 1u);
	grants[created.session].rights = original;
}

Test(session_server, identity_revocation_collects_session_and_domain) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	revoke_tree(last_context);
	struct channel_event event = {.type = CHANNEL_EVENT_CAP_ZERO_GRANTS, .object_id = 2u};
	session_manager_handle_event(&manager, &event);
	cr_assert_eq(manager.session_count, 0u);
	cr_assert_eq(terminations, 1u);
	cr_assert_not(grant_live(created.session));
	cr_assert_not(grant_live(created.domain));
}

Test(session_server, authentication_rejects_a_forged_requester) {
	setup();
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	struct session_authenticate_request req = {
		.header = {.op = SESSION_MANAGER_OP_AUTHENTICATE}, .uid = 2000u, .requester = SESSION_PROCESS
	};
	invoke(auth_cap, OUTSIDE_PROCESS, &req, sizeof(req), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
	cr_assert_eq(authentications, 1u);
}

Test(session_server, list_pages_sessions_and_checks_capacity) {
	setup();
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cap_id_t source = make_grant(FRONTEND_ENDPOINT, 2u, CAP_ID_INVALID, OPENER_PID, CAP_CALL | CAP_DELEGATE);
	frontend = make_grant(FRONTEND_ENDPOINT, 2u, source, MANAGER_PID, SESSION_FRONTEND_RIGHTS);
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	struct session_list_request req = {
		.header = {.op = SESSION_MANAGER_OP_LIST_SESSIONS}, .offset = 1u, .capacity = 1u
	};
	invoke(manager_cap, OPENER_PID, &req, sizeof(req), sizeof(struct session_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(response_size, sizeof(struct session_info));
	cr_assert_eq(response.info[0].id, 2u);
	cr_assert_eq(response.info[0].reserved, 0u);
	req.capacity = 2u;
	invoke(manager_cap, OPENER_PID, &req, sizeof(req), sizeof(struct session_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_BAD_ARGUMENT);
	grants[manager_cap].rights = CAP_CALL;
	invoke(manager_cap, OPENER_PID, &req, sizeof(req), 2u * sizeof(struct session_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_DENIED);
}

Test(session_server, saturated_open_releases_transferred_frontend) {
	setup();
	defer_worker = true;
	struct session_authenticate_request auth = {
		.header = {.op = SESSION_MANAGER_OP_AUTHENTICATE}, .uid = 1000u, .requester = SESSION_PROCESS
	};
	for (unsigned i = 0u; i < SESSION_MAX_WORKERS; i++) invoke(auth_cap, IDENTITY_MANAGER_PID, &auth, sizeof(auth), 0u);
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_not(grant_live(frontend));
}

Test(session_server, failed_validity_query_retains_context_for_cleanup_retry) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);

	defer_cleanup_worker = true;
	fail_context_revoke = true;
	fail_context_validity = true;
	struct session_request_header close = {.op = SESSION_OP_CLOSE};
	invoke(created.session, OPENER_PID, &close, sizeof(close), 0u);

	cr_assert_eq(response_status, SYSCALL_STATUS_FAILED);
	cr_assert_eq(manager.cleanup_count, 1u);
	cr_assert(grant_live(last_context));
	cr_assert(binding_exists());

	fail_context_revoke = false;
	fail_context_validity = false;
	struct channel_event event = {.type = CHANNEL_EVENT_CAP_ZERO_GRANTS, .object_id = 2u};
	session_manager_handle_event(&manager, &event);
	cr_assert_eq(manager.cleanup_count, 0u);
	cr_assert_not(grant_live(last_context));
	cr_assert_not(binding_exists());
}

Test(session_server, frontend_remains_claimed_while_cleanup_is_retrying) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);

	defer_cleanup_worker = true;
	frontend_drop_failures = 2u;
	struct session_request_header close = {.op = SESSION_OP_CLOSE};
	invoke(created.session, OPENER_PID, &close, sizeof(close), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_FAILED);
	cr_assert(grant_live(frontend));

	/* The retry at the start of OPEN also fails; it must not transfer the
	 * same frontend to another worker while cleanup still owns it. */
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(manager.cleanup_count, 1u);
	cr_assert(grant_live(frontend));

	struct channel_event event = {.type = CHANNEL_EVENT_CAP_ZERO_GRANTS, .object_id = 2u};
	session_manager_handle_event(&manager, &event);
	cr_assert_eq(manager.cleanup_count, 0u);
	cr_assert_not(grant_live(frontend));
}

Test(session_server, failed_guard_query_does_not_destroy_a_live_session) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);

	validity_error_cap = session_guard;
	struct channel_event event = {.type = CHANNEL_EVENT_CAP_ZERO_GRANTS, .object_id = 2u};
	session_manager_handle_event(&manager, &event);
	cr_assert_eq(manager.session_count, 1u);
	cr_assert_eq(terminations, 0u);

	validity_error_cap = CAP_ID_INVALID;
	struct session_request_header info = {.op = SESSION_OP_GET_INFO};
	invoke(created.session, OPENER_PID, &info, sizeof(info), sizeof(struct session_info));
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
}

Test(session_server, failed_worker_start_retries_frontend_release) {
	setup();
	fail_spawn_once = true;
	frontend_drop_failures = 1u;
	(void)open_session();

	cr_assert_eq(response_status, SYSCALL_STATUS_FAILED);
	cr_assert_eq(manager.workers, 0u);
	cr_assert_eq(manager.pending_opens, 0u);
	cr_assert_not(grant_live(frontend));
}

Test(session_server, frontend_remains_claimed_while_cleanup_is_running) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);

	/* Try to reuse the grant after the session is detached, while its cleanup
	 * owner is still dropping the frontend and before anything is queued. */
	reenter_frontend_drop = true;
	struct session_request_header close = {.op = SESSION_OP_CLOSE};
	invoke(created.session, OPENER_PID, &close, sizeof(close), 0u);

	cr_assert_eq(reentrant_open_status, SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(manager.session_count, 0u);
	cr_assert_not(grant_live(frontend));
}

Test(session_server, frontend_death_closes_its_session) {
	setup();
	struct session_open_response created = open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	cr_assert_eq(manager.session_count, 1u);

	revoke_tree(frontend);
	session_manager_poll(&manager);
	cr_assert_eq(manager.session_count, 0u);
	cr_assert_eq(terminations, 1u);
	cr_assert_not(binding_exists());
	cr_assert_not(grant_live(created.session));
	cr_assert_not(grant_live(created.context));
	cr_assert_not(grant_live(created.domain));
}

Test(session_server, frontend_liveness_query_failure_does_not_close_a_session) {
	setup();
	(void)open_session();
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
	validity_error_cap = frontend;
	session_manager_poll(&manager);
	cr_assert_eq(manager.session_count, 1u);
	cr_assert_eq(terminations, 0u);
	validity_error_cap = CAP_ID_INVALID;
	struct session_request_header close = {.op = SESSION_OP_CLOSE};
	invoke(client_session, OPENER_PID, &close, sizeof(close), 0u);
	cr_assert_eq(response_status, SYSCALL_STATUS_OK);
}

Test(session_server, frontend_monitor_start_failure_is_reported) {
	setup();
	defer_worker = true;
	cr_assert_eq(session_manager_start_monitor(&manager), SYSCALL_STATUS_OK);
	fail_spawn_once = true;
	cr_assert_eq(session_manager_start_monitor(&manager), SYSCALL_STATUS_FAILED);
}
