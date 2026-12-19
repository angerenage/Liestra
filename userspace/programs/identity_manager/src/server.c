#include "server.h"

#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/thread.h>
#include <runtime/context_manager.h>
#include <runtime/session_manager.h>

#include "configuration.h"

#define ANCHOR_RIGHTS ((cap_rights_t)(CAP_DERIVE | CAP_DELEGATE))

_Static_assert(IDENTITY_AUTHENTICATOR_RIGHTS == SESSION_AUTHENTICATOR_RIGHTS, "authenticator rights must match");

struct identity_context_record {
	struct identity_context_info info;
	cap_id_t user_proof, group_proof;
	uint64_t user_guard, group_guard;
	struct identity_context_record* next;
};

struct identity_authorization {
	uint64_t object;
	cap_id_t anchor;
	context_id_t source, target;
	bool target_has_uid;
	struct identity_path path;
	struct identity_authorization* next;
};

struct identity_elevation_job {
	struct identity_manager* manager;
	struct cap_request call;
	struct identity_elevate_request request;
	struct identity_context_info source;
	struct identity_context_info target;
	cap_id_t source_user_proof, source_group_proof;
	cap_id_t target_user_proof, target_group_proof;
	cap_id_t authenticator;
	uint64_t authenticator_generation;
};

static void state_lock(struct identity_manager* manager) {
	while (__atomic_test_and_set(&manager->state_locked, __ATOMIC_ACQUIRE)) __asm__ volatile("" ::: "memory");
}

static void state_unlock(struct identity_manager* manager) {
	__atomic_clear(&manager->state_locked, __ATOMIC_RELEASE);
}

static bool reply(const struct cap_request* call, const void* data, size_t size, syscall_status_t status) {
	return channel_reply(call->call_id, data, size, status) == SYSCALL_STATUS_OK;
}

static void fail(const struct cap_request* call, syscall_status_t status) {
	(void)reply(call, NULL, 0u, status);
}

static bool require(const struct cap_request* call, cap_rights_t rights, size_t request, size_t response) {
	if ((call->rights & (CAP_CALL | rights)) != (CAP_CALL | rights)) {
		fail(call, SYSCALL_STATUS_DENIED);
		return false;
	}
	if (call->request_size != request || call->response_capacity < response) {
		fail(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return false;
	}
	return true;
}

static uint64_t allocate_object(struct identity_manager* m) {
	return m->next_object == UINT64_MAX ? 0u : m->next_object++;
}

static bool grant_valid(struct identity_manager* m, cap_id_t cap, cap_rights_t rights) {
	bool valid = false;
	return cap != CAP_ID_INVALID && process_validate_capability(m->self, cap, rights, &valid) == SYSCALL_STATUS_OK &&
	       valid;
}

static syscall_status_t resolve_context(struct identity_manager* m, const struct cap_request* call, cap_id_t proof,
		cap_rights_t rights, struct context_info* out, bool owned) {
	bool valid = false;
	if (proof == CAP_ID_INVALID ||
			process_validate_delegated_capability(m->self, proof, rights, call->caller, m->context_provider, &valid) !=
					SYSCALL_STATUS_OK ||
			!valid) {
		if (owned && proof != CAP_ID_INVALID) (void)cap_drop(proof);
		return SYSCALL_STATUS_DENIED;
	}
	if (context_get_info(proof, out) != SYSCALL_STATUS_OK || out->id == CONTEXT_ID_INVALID ||
			out->environment_id != m->environment || !grant_valid(m, proof, rights)) {
		(void)cap_drop(proof);
		return SYSCALL_STATUS_DENIED;
	}
	return SYSCALL_STATUS_OK;
}

static struct identity_context_record* find_context(struct identity_manager* m, context_id_t id) {
	for (struct identity_context_record* c = m->contexts; c != NULL; c = c->next)
		if (c->info.context == id) return c;
	return NULL;
}

static struct identity_context_record* find_group_context(struct identity_manager* m, identity_gid_t gid) {
	if (gid == IDENTITY_ID_INVALID) return NULL;
	for (struct identity_context_record* c = m->contexts; c != NULL; c = c->next)
		if (c->info.gid == gid) return c;
	return NULL;
}

static void remove_authorization(struct identity_manager* m, struct identity_authorization** cursor) {
	struct identity_authorization* a = *cursor;
	(void)cap_unpublish(m->endpoint, a->object);
	*cursor = a->next;
	free(a);
	m->authorization_count--;
}

static void clear_binding(struct identity_manager* m, struct identity_context_record* c, bool user) {
	struct identity_authorization** cursor = &m->authorizations;
	while (*cursor != NULL) {
		struct identity_authorization* a = *cursor;
		bool uses_binding = user ? (a->target_has_uid || a->path.uid != IDENTITY_ID_INVALID)
		                         : a->path.identity_gid != IDENTITY_ID_INVALID;
		if ((a->source == c->info.context && uses_binding) || a->target == c->info.context)
			remove_authorization(m, cursor);
		else cursor = &a->next;
	}
	cap_id_t* proof = user ? &c->user_proof : &c->group_proof;
	uint64_t* guard = user ? &c->user_guard : &c->group_guard;
	if (*guard != 0u) (void)cap_unpublish(m->endpoint, *guard);
	if (*proof != CAP_ID_INVALID) (void)cap_drop(*proof);
	*proof = CAP_ID_INVALID;
	*guard = 0u;
	if (user) c->info.uid = IDENTITY_ID_INVALID;
	else c->info.gid = IDENTITY_ID_INVALID;
}

static void prune_bindings(struct identity_manager* m) {
	struct identity_context_record** cursor = &m->contexts;
	while (*cursor != NULL) {
		struct identity_context_record* c = *cursor;
		if (c->user_proof != CAP_ID_INVALID && !grant_valid(m, c->user_proof, IDENTITY_CONTEXT_ADMIN_RIGHTS))
			clear_binding(m, c, true);
		if (c->group_proof != CAP_ID_INVALID && !grant_valid(m, c->group_proof, IDENTITY_CONTEXT_ADMIN_RIGHTS))
			clear_binding(m, c, false);
		if (c->user_proof == CAP_ID_INVALID && c->group_proof == CAP_ID_INVALID) {
			*cursor = c->next;
			free(c);
			m->context_count--;
		}
		else cursor = &c->next;
	}
}

static void collect_authorizations(struct identity_manager* m) {
	struct identity_authorization** cursor = &m->authorizations;
	while (*cursor != NULL) {
		struct identity_authorization* a = *cursor;
		/* A dropped temporary grant reparents its children to the anchor.
		 * Conditional full revocation is atomic against new derivations. */
		syscall_status_t status = cap_revoke_if_unused(a->anchor);
		if (status == SYSCALL_STATUS_OK || !grant_valid(m, a->anchor, ANCHOR_RIGHTS)) remove_authorization(m, cursor);
		else cursor = &a->next;
	}
}

static bool path_for_group(struct identity_manager* m, const struct identity_context_record* c, identity_gid_t gid,
		bool elevation, struct identity_path* path) {
	return c != NULL && identity_policy_find_path(m->policy, c->info.uid, c->info.gid, gid, elevation, path);
}

static void get_context(struct identity_manager* m, const struct cap_request* call, const void* data) {
	struct identity_context_request req;
	struct context_info info;
	if (!require(call, CAP_READ, sizeof(req), sizeof(struct identity_context_info))) return;

	memcpy(&req, data, sizeof(req));
	syscall_status_t status = resolve_context(m, call, req.context, IDENTITY_CONTEXT_PROOF_RIGHTS, &info, false);
	if (status != SYSCALL_STATUS_OK) {
		fail(call, status);
		return;
	}

	struct identity_context_record* c = find_context(m, info.id);
	struct identity_context_info result = {info.id, IDENTITY_ID_INVALID, IDENTITY_ID_INVALID};
	if (c != NULL) result = c->info;

	(void)cap_drop(req.context);
	(void)reply(call, &result, sizeof(result), SYSCALL_STATUS_OK);
}

static void set_binding(struct identity_manager* m, const struct cap_request* call, const void* data, bool user) {
	struct identity_set_request req;
	struct context_info info;
	if (!require(call, CAP_WRITE, sizeof(req), 0u)) return;

	memcpy(&req, data, sizeof(req));
	syscall_status_t status = resolve_context(m, call, req.context, IDENTITY_CONTEXT_ADMIN_RIGHTS, &info, false);
	if (status != SYSCALL_STATUS_OK) {
		fail(call, status);
		return;
	}

	struct identity_context_record* c = find_context(m, info.id);
	bool created = false;
	if (req.id != IDENTITY_ID_INVALID) {
		if (user ? !identity_policy_user(m->policy, req.id) : !identity_policy_group(m->policy, req.id)) {
			status = SYSCALL_STATUS_UNAVAILABLE;
			goto done;
		}
		if (!user) {
			struct identity_context_record* other = find_group_context(m, req.id);
			if (other != NULL && other != c) {
				status = SYSCALL_STATUS_DENIED;
				goto done;
			}
		}
	}

	if (c == NULL && req.id == IDENTITY_ID_INVALID) goto done;
	if (c != NULL && (user ? c->info.uid : c->info.gid) == req.id) goto done;
	if (c == NULL) {
		if (m->context_count == IDENTITY_MAX_CONTEXTS || (c = calloc(1u, sizeof(*c))) == NULL) {
			status = SYSCALL_STATUS_FAILED;
			goto done;
		}
		c->info = (struct identity_context_info){info.id, IDENTITY_ID_INVALID, IDENTITY_ID_INVALID};
		created = true;
	}

	/* Do not silently replace an already assigned identity. A trusted binder
	 * can explicitly clear it; bind before sharing the context. */
	if (req.id != IDENTITY_ID_INVALID && (user ? c->info.uid : c->info.gid) != IDENTITY_ID_INVALID) {
		status = SYSCALL_STATUS_DENIED;
		goto done;
	}

	uint64_t guard = 0u;
	if (req.id != IDENTITY_ID_INVALID) {
		cap_id_t guard_cap;
		guard = allocate_object(m);
		if (guard == 0u ||
				cap_publish(m->endpoint, guard, m->pid, CAP_READ, req.context, &guard_cap) != SYSCALL_STATUS_OK) {
			status = SYSCALL_STATUS_FAILED;
			goto done;
		}
		if (!grant_valid(m, req.context, IDENTITY_CONTEXT_ADMIN_RIGHTS)) {
			(void)cap_unpublish(m->endpoint, guard);
			status = SYSCALL_STATUS_DENIED;
			goto done;
		}
	}

	if (created) {
		c->next = m->contexts;
		m->contexts = c;
		m->context_count++;
		created = false;
	}

	clear_binding(m, c, user);
	if (req.id != IDENTITY_ID_INVALID) {
		if (user) {
			c->info.uid = req.id;
			c->user_proof = req.context;
			c->user_guard = guard;
		}
		else {
			c->info.gid = req.id;
			c->group_proof = req.context;
			c->group_guard = guard;
		}
		/* Committed association is not rolled back after a lost reply. */
		(void)reply(call, NULL, 0u, SYSCALL_STATUS_OK);
		return;
	}

done:
	if (created) free(c);
	(void)cap_drop(req.context);
	prune_bindings(m);
	(void)reply(call, NULL, 0u, status);
}

static bool elevation_target_valid(struct identity_manager* m, const struct identity_context_record* source,
		const struct identity_context_record* target) {
	if (!grant_valid(m, target->group_proof, IDENTITY_CONTEXT_ADMIN_RIGHTS)) return false;
	if (target->info.uid == IDENTITY_ID_INVALID) return true;
	if (!grant_valid(m, target->user_proof, IDENTITY_CONTEXT_ADMIN_RIGHTS)) return false;
	return source->info.uid == IDENTITY_ID_INVALID || grant_valid(m, source->user_proof, IDENTITY_CONTEXT_ADMIN_RIGHTS);
}

static bool elevation_snapshot_valid(struct identity_manager* m, const struct identity_elevation_job* job,
		const struct identity_context_record* source, const struct identity_context_record* target) {
	return source != NULL && target != NULL && source->info.context == job->source.context &&
	       source->info.uid == job->source.uid && source->info.gid == job->source.gid &&
	       target->info.context == job->target.context && target->info.uid == job->target.uid &&
	       target->info.gid == job->target.gid && source->user_proof == job->source_user_proof &&
	       source->group_proof == job->source_group_proof && target->user_proof == job->target_user_proof &&
	       target->group_proof == job->target_group_proof && m->authenticator == job->authenticator &&
	       m->authenticator_generation == job->authenticator_generation &&
	       grant_valid(m, job->authenticator, IDENTITY_AUTHENTICATOR_RIGHTS);
}

static void authentication_worker(const struct identity_elevation_job* job);

static syscall_status_t start_authentication(struct identity_manager* m, const struct cap_request* call,
		const struct identity_elevate_request* request, const struct identity_context_record* source,
		const struct identity_context_record* target) {
	if (!grant_valid(m, m->authenticator, IDENTITY_AUTHENTICATOR_RIGHTS)) return SYSCALL_STATUS_DENIED;
	if (m->authentication_workers == IDENTITY_MAX_AUTH_WORKERS) return SYSCALL_STATUS_UNAVAILABLE;

	struct identity_elevation_job job = {
		.manager = m,
		.call = *call,
		.request = *request,
		.source = source->info,
		.target = target->info,
		.source_user_proof = source->user_proof,
		.source_group_proof = source->group_proof,
		.target_user_proof = target->user_proof,
		.target_group_proof = target->group_proof,
		.authenticator = m->authenticator,
		.authenticator_generation = m->authenticator_generation,
	};
	/* Only the envelope values are used after the dispatcher's buffer is reused. */
	job.call.request = NULL;
	job.call.response = NULL;
	m->authentication_workers++;
	syscall_status_t status =
			process_spawn_detached_thread(m->self, (uintptr_t)authentication_worker, &job, sizeof(job), NULL, 0u);
	if (status != SYSCALL_STATUS_OK) {
		m->authentication_workers--;
		return SYSCALL_STATUS_FAILED;
	}
	return SYSCALL_STATUS_OK;
}

static void authorize(struct identity_manager* m, const struct cap_request* call, const void* data, bool elevation,
		const struct identity_elevation_job* authenticated) {
	cap_id_t proof;
	identity_uid_t uid = IDENTITY_ID_INVALID;
	identity_gid_t gid;
	cap_rights_t rights = 0u;
	struct identity_elevate_request elevation_request = {0};
	if (elevation) {
		struct identity_elevate_request req;
		if (!require(call, 0u, sizeof(req), sizeof(struct identity_cap_response))) return;
		memcpy(&req, data, sizeof(req));
		elevation_request = req;
		proof = req.source_context;
		gid = req.gid;
		rights = req.rights;
	}
	else {
		struct identity_authorize_request req;
		if (!require(call, 0u, sizeof(req), sizeof(struct identity_cap_response))) return;
		memcpy(&req, data, sizeof(req));
		proof = req.context;
		uid = req.uid;
		gid = req.gid;
	}

	struct context_info info;
	syscall_status_t status =
			resolve_context(m, call, proof, IDENTITY_CONTEXT_SOURCE_RIGHTS, &info, authenticated != NULL);
	if (status != SYSCALL_STATUS_OK) {
		fail(call, status);
		return;
	}

	struct identity_context_record* source = find_context(m, info.id);
	struct identity_context_record* target = NULL;
	struct identity_authorization* a = NULL;
	struct identity_cap_response response = {0};
	status = SYSCALL_STATUS_DENIED;
	if (source == NULL) goto done;
	if ((uid == IDENTITY_ID_INVALID) == (gid == IDENTITY_ID_INVALID)) {
		status = SYSCALL_STATUS_BAD_ARGUMENT;
		goto done;
	}
	if (elevation) {
		if ((rights & CAP_CALL) == 0u || (rights & ~CONTEXT_DEFAULT_RIGHTS) != 0u) {
			status = SYSCALL_STATUS_BAD_ARGUMENT;
			goto done;
		}
		target = find_group_context(m, gid);
		if (target == NULL || target == source || !elevation_target_valid(m, source, target)) goto done;

		struct identity_path path;
		if (!path_for_group(m, source, gid, true, &path)) goto done;
		cap_id_t path_proof = path.uid != IDENTITY_ID_INVALID ? source->user_proof : source->group_proof;
		if (!grant_valid(m, path_proof, IDENTITY_CONTEXT_ADMIN_RIGHTS)) goto done;

		bool needs_authentication = target->info.uid != IDENTITY_ID_INVALID && target->info.uid != source->info.uid;
		if (authenticated != NULL) {
			if (!needs_authentication || !elevation_snapshot_valid(m, authenticated, source, target)) goto done;
		}
		else if (needs_authentication) {
			status = start_authentication(m, call, &elevation_request, source, target);
			if (status == SYSCALL_STATUS_OK) return;
			goto done;
		}
	}

	/* No cache or sharing by context ID. Collect idle anchors before the
	 * resource limit is checked, including after a long-lived client drops. */
	collect_authorizations(m);
	if (m->authorization_count == IDENTITY_MAX_AUTHORIZATIONS || (a = calloc(1u, sizeof(*a))) == NULL) {
		status = SYSCALL_STATUS_FAILED;
		goto done;
	}

	a->anchor = CAP_ID_INVALID;
	if (uid != IDENTITY_ID_INVALID) {
		if (source->info.uid != uid || !identity_policy_user(m->policy, uid)) goto done;
		a->path = (struct identity_path){.uid = uid, .identity_gid = IDENTITY_ID_INVALID, .first = IDENTITY_ID_INVALID};
	}
	else if (!path_for_group(m, source, gid, elevation, &a->path)) {
		goto done;
	}

	a->object = allocate_object(m);
	if (a->object == 0u) {
		status = SYSCALL_STATUS_FAILED;
		goto done;
	}
	a->source = info.id;
	a->target = target == NULL ? CONTEXT_ID_INVALID : target->info.context;
	a->target_has_uid = target != NULL && target->info.uid != IDENTITY_ID_INVALID;
	status = cap_publish(m->endpoint, a->object, m->pid, ANCHOR_RIGHTS, proof, &a->anchor);
	if (status != SYSCALL_STATUS_OK) goto done;

	if (elevation) {
		/* The anchor targets this manager, so the parent sent to the Context
		 * Manager is a direct delegation. No public intermediate grant. */
		status = context_issue(
				target->group_proof, m->context_provider_pid, a->anchor, call->caller, rights, &response.capability);
	}
	else {
		status = cap_delegate(a->anchor, call->caller, IDENTITY_AUTHORIZATION_RIGHTS, &response.capability);
	}
	if (status != SYSCALL_STATUS_OK) goto done;

	cap_id_t identity_proof = a->path.uid != IDENTITY_ID_INVALID ? source->user_proof : source->group_proof;
	if (!grant_valid(m, proof, IDENTITY_CONTEXT_SOURCE_RIGHTS) || !grant_valid(m, a->anchor, ANCHOR_RIGHTS) ||
			!grant_valid(m, identity_proof, IDENTITY_CONTEXT_ADMIN_RIGHTS) ||
			(target != NULL && !elevation_target_valid(m, source, target)) ||
			(authenticated != NULL && !elevation_snapshot_valid(m, authenticated, source, target))) {
		status = SYSCALL_STATUS_DENIED;
		goto done;
	}
	if (cap_drop(proof) != SYSCALL_STATUS_OK) {
		status = SYSCALL_STATUS_DENIED;
		goto done;
	}

	if (reply(call, &response, sizeof(response), SYSCALL_STATUS_OK)) {
		a->next = m->authorizations;
		m->authorizations = a;
		m->authorization_count++;
		return;
	}
	(void)cap_unpublish(m->endpoint, a->object);
	free(a);
	return;

done:
	if (a != NULL && a->anchor != CAP_ID_INVALID) (void)cap_unpublish(m->endpoint, a->object);
	free(a);
	(void)cap_drop(proof);
	fail(call, status);
}

static void authentication_worker(const struct identity_elevation_job* job) {
	struct identity_manager* m = job->manager;
	syscall_status_t status = session_authenticate(job->authenticator, job->target.uid, job->call.caller);

	state_lock(m);
	if (m->shutting_down || status != SYSCALL_STATUS_OK) {
		(void)cap_drop(job->request.source_context);
		fail(&job->call, SYSCALL_STATUS_DENIED);
	}
	else authorize(m, &job->call, &job->request, true, job);
	m->authentication_workers--;
	state_unlock(m);
	thread_exit(0u);
}

static void set_authenticator(struct identity_manager* m, const struct cap_request* call, const void* data) {
	struct identity_set_authenticator_request req;
	if (!require(call, CAP_WRITE, sizeof(req), 0u)) return;
	memcpy(&req, data, sizeof(req));

	if (req.authenticator != CAP_ID_INVALID) {
		bool valid = false;
		if (process_validate_delegated_capability(
					m->self, req.authenticator, IDENTITY_AUTHENTICATOR_RIGHTS, call->caller, CAP_ID_INVALID, &valid) !=
						SYSCALL_STATUS_OK ||
				!valid) {
			fail(call, SYSCALL_STATUS_DENIED);
			return;
		}
	}
	if (m->authenticator_generation == UINT64_MAX) {
		fail(call, SYSCALL_STATUS_FAILED);
		return;
	}
	cap_id_t previous = m->authenticator;
	m->authenticator = req.authenticator;
	m->authenticator_generation++;
	if (previous != CAP_ID_INVALID && previous != req.authenticator) (void)cap_drop(previous);
	(void)reply(call, NULL, 0u, SYSCALL_STATUS_OK);
}

static void reload(struct identity_manager* m, const struct cap_request* call, const void* data) {
	struct identity_reload_request req;
	if (!require(call, CAP_WRITE, sizeof(req), 0u)) return;
	memcpy(&req, data, sizeof(req));
	if (!identity_configuration_path_valid(req.path)) {
		fail(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	struct identity_policy* next = NULL;
	syscall_status_t status = identity_configuration_load(req.path, &next);
	if (status == SYSCALL_STATUS_OK &&
			(!identity_policy_replacement_valid(m->policy, next) || m->revision == UINT64_MAX))
		status = SYSCALL_STATUS_BAD_ARGUMENT;
	if (status != SYSCALL_STATUS_OK) {
		free(next);
		fail(call, status);
		return;
	}

	struct identity_authorization** cursor = &m->authorizations;
	while (*cursor != NULL) {
		if (!identity_policy_path_valid(next, &(*cursor)->path)) remove_authorization(m, cursor);
		else cursor = &(*cursor)->next;
	}

	for (struct identity_context_record* c = m->contexts; c != NULL; c = c->next) {
		if (c->info.uid != IDENTITY_ID_INVALID && !identity_policy_user(next, c->info.uid)) clear_binding(m, c, true);
		if (c->info.gid != IDENTITY_ID_INVALID && !identity_policy_group(next, c->info.gid)) clear_binding(m, c, false);
	}

	free(m->policy);
	m->policy = next;
	m->revision++;
	prune_bindings(m);
	collect_authorizations(m);
	(void)reply(call, NULL, 0u, SYSCALL_STATUS_OK);
}

static bool id_matches(uint32_t filter, uint32_t id) {
	return filter == IDENTITY_ID_INVALID || filter == id;
}

static bool filter_valid(uint32_t op, const struct identity_filter* f) {
	if (memchr(f->name, '\0', sizeof(f->name)) == NULL) return false;
	if (op != IDENTITY_OP_LIST_USERS && op != IDENTITY_OP_LIST_MEMBERSHIPS && op != IDENTITY_OP_LIST_CONTEXTS &&
			f->uid != IDENTITY_ID_INVALID)
		return false;
	if (op != IDENTITY_OP_LIST_USERS && op != IDENTITY_OP_LIST_GROUPS && f->name[0] != '\0') return false;
	if (op != IDENTITY_OP_LIST_CONTEXTS && f->context != CONTEXT_ID_INVALID) return false;
	if (op != IDENTITY_OP_LIST_RELATIONS &&
			(f->related_gid != IDENTITY_ID_INVALID || f->relation_kind != IDENTITY_RELATION_ANY))
		return false;
	return f->relation_kind == IDENTITY_RELATION_ANY || f->relation_kind == IDENTITY_RELATION_MEMBER ||
	       f->relation_kind == IDENTITY_RELATION_CONTAINS;
}

static bool matches(struct identity_manager* m, uint32_t op, const struct identity_filter* f, const void* item) {
	struct identity_path path;
	switch (op) {
	case IDENTITY_OP_LIST_USERS: {
		const struct identity_user_info* u = item;
		return id_matches(f->uid, u->uid) && (f->name[0] == '\0' || strcmp(f->name, u->name) == 0) &&
		       (f->gid == IDENTITY_ID_INVALID ||
					   identity_policy_find_path(m->policy, u->uid, IDENTITY_ID_INVALID, f->gid, false, &path));
	}
	case IDENTITY_OP_LIST_GROUPS: {
		const struct identity_group_info* g = item;
		return id_matches(f->gid, g->gid) && (f->name[0] == '\0' || strcmp(f->name, g->name) == 0);
	}
	case IDENTITY_OP_LIST_MEMBERSHIPS: {
		const struct identity_membership* r = item;
		return id_matches(f->uid, r->uid) && id_matches(f->gid, r->gid);
	}
	case IDENTITY_OP_LIST_RELATIONS: {
		const struct identity_relation* r = item;
		return id_matches(f->gid, r->from) && id_matches(f->related_gid, r->to) &&
		       (f->relation_kind == IDENTITY_RELATION_ANY || f->relation_kind == (uint32_t)r->kind);
	}
	case IDENTITY_OP_LIST_CONTEXTS: {
		const struct identity_context_info* c = item;
		return id_matches(f->uid, c->uid) && id_matches(f->gid, c->gid) &&
		       (f->context == CONTEXT_ID_INVALID || f->context == c->context);
	}
	default:
		return false;
	}
}

static void list_records(struct identity_manager* m, const struct cap_request* call, const void* data, uint32_t op) {
	struct identity_list_request req;
	if (!require(call, CAP_READ, sizeof(req), 0u)) return;

	memcpy(&req, data, sizeof(req));
	const void* records = NULL;
	size_t count, size;

	switch (op) {
	case IDENTITY_OP_LIST_USERS:
		records = m->policy->users;
		count = m->policy->user_count;
		size = sizeof(struct identity_user_info);
		break;
	case IDENTITY_OP_LIST_GROUPS:
		records = m->policy->groups;
		count = m->policy->group_count;
		size = sizeof(struct identity_group_info);
		break;
	case IDENTITY_OP_LIST_MEMBERSHIPS:
		records = m->policy->memberships;
		count = m->policy->membership_count;
		size = sizeof(struct identity_membership);
		break;
	case IDENTITY_OP_LIST_RELATIONS:
		records = m->policy->relations;
		count = m->policy->relation_count;
		size = sizeof(struct identity_relation);
		break;
	case IDENTITY_OP_LIST_CONTEXTS:
		count = m->context_count;
		size = sizeof(struct identity_context_info);
		break;
	default:
		fail(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	if (!filter_valid(op, &req.filter) || req.capacity > call->response_capacity / size) {
		fail(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	bool admin = call->object_id == IDENTITY_ADMIN_OBJECT_ID && (call->rights & CAP_WRITE) != 0u;
	struct context_info source_info = {0};
	struct identity_context_record* source = NULL;

	if (op == IDENTITY_OP_LIST_CONTEXTS && !admin) {
		syscall_status_t status =
				resolve_context(m, call, req.source_context, IDENTITY_CONTEXT_PROOF_RIGHTS, &source_info, false);
		if (status != SYSCALL_STATUS_OK) {
			fail(call, status);
			return;
		}
		source = find_context(m, source_info.id);
		(void)cap_drop(req.source_context);
	}
	else if (req.source_context != CAP_ID_INVALID) {
		fail(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	if (req.capacity == 0u) {
		(void)reply(call, NULL, 0u, SYSCALL_STATUS_OK);
		return;
	}

	uint8_t* result = calloc((size_t)req.capacity, size);
	if (result == NULL) {
		fail(call, SYSCALL_STATUS_FAILED);
		return;
	}

	size_t returned = 0u;
	uint64_t skipped = 0u;
	struct identity_context_record* c = m->contexts;
	for (size_t i = 0u; i < count && returned < req.capacity; i++) {
		const void* item;
		if (op == IDENTITY_OP_LIST_CONTEXTS) {
			struct identity_context_record* current = c;
			c = c->next;
			struct identity_path path;
			if (!admin && current->info.context != source_info.id &&
					!path_for_group(m, source, current->info.gid, true, &path))
				continue;
			item = &current->info;
		}
		else {
			item = (const uint8_t*)records + i * size;
		}

		if (!matches(m, op, &req.filter, item)) continue;
		if (skipped < req.offset) {
			skipped++;
			continue;
		}
		memcpy(result + returned++ * size, item, size);
	}

	(void)reply(call, returned == 0u ? NULL : result, returned * size, SYSCALL_STATUS_OK);
	free(result);
}

static void dispatch_locked(struct identity_manager* m, const struct cap_request* call, const void* data) {
	if (m == NULL || call == NULL) return;

	if (data == NULL || call->request_size < sizeof(struct identity_request_header) ||
			call->request_size > CAP_MAX_REQUEST_SIZE || call->response_capacity > CAP_MAX_RESPONSE_SIZE ||
			call->caller == PROCESS_PID_INVALID || call->cap_id == CAP_ID_INVALID) {
		fail(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	if (call->object_id != IDENTITY_PUBLIC_OBJECT_ID && call->object_id != IDENTITY_ADMIN_OBJECT_ID &&
			call->object_id != IDENTITY_BINDER_OBJECT_ID) {
		fail(call, SYSCALL_STATUS_UNAVAILABLE);
		return;
	}

	struct identity_request_header header;
	memcpy(&header, data, sizeof(header));
	prune_bindings(m);

	switch (header.op) {
	case IDENTITY_OP_GET_INFO: {
		if (!require(call, CAP_READ, sizeof(header), sizeof(struct identity_namespace_info))) return;
		const struct identity_namespace_info info = {
			m->environment, m->pid, m->revision, m->policy->user_count, m->policy->group_count
		};
		(void)reply(call, &info, sizeof(info), SYSCALL_STATUS_OK);
		return;
	}
	case IDENTITY_OP_LIST_USERS:
	case IDENTITY_OP_LIST_GROUPS:
	case IDENTITY_OP_LIST_MEMBERSHIPS:
	case IDENTITY_OP_LIST_RELATIONS:
	case IDENTITY_OP_LIST_CONTEXTS:
		list_records(m, call, data, header.op);
		return;
	case IDENTITY_OP_GET_CONTEXT:
		get_context(m, call, data);
		return;
	case IDENTITY_OP_SET_USER:
	case IDENTITY_OP_SET_GROUP:
		if (call->object_id == IDENTITY_BINDER_OBJECT_ID) set_binding(m, call, data, header.op == IDENTITY_OP_SET_USER);
		else fail(call, SYSCALL_STATUS_DENIED);
		return;
	case IDENTITY_OP_AUTHORIZE:
	case IDENTITY_OP_ELEVATE:
		authorize(m, call, data, header.op == IDENTITY_OP_ELEVATE, NULL);
		return;
	case IDENTITY_OP_SET_AUTHENTICATOR:
		if (call->object_id == IDENTITY_ADMIN_OBJECT_ID) set_authenticator(m, call, data);
		else fail(call, SYSCALL_STATUS_DENIED);
		return;
	case IDENTITY_OP_RELOAD:
		if (call->object_id == IDENTITY_ADMIN_OBJECT_ID) reload(m, call, data);
		else fail(call, SYSCALL_STATUS_DENIED);
		return;
	default:
		fail(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
}

void identity_manager_dispatch(struct identity_manager* m, const struct cap_request* call, const void* data) {
	if (m == NULL || call == NULL) return;
	state_lock(m);
	if (m->shutting_down) fail(call, SYSCALL_STATUS_UNAVAILABLE);
	else dispatch_locked(m, call, data);
	state_unlock(m);
}

void identity_manager_handle_event(struct identity_manager* m, const struct channel_event* event) {
	if (m == NULL || event == NULL || event->type != CHANNEL_EVENT_CAP_ZERO_GRANTS || event->reserved != 0u) return;
	state_lock(m);
	if (!m->shutting_down) {
		prune_bindings(m);
		collect_authorizations(m);
	}
	state_unlock(m);
}

syscall_status_t identity_manager_initialize(struct identity_manager* m, channel_id_t endpoint, process_id_t pid,
		cap_id_t self, cap_id_t provider, process_id_t provider_pid, environment_id_t environment,
		struct identity_policy* policy, process_id_t bootstrap, cap_id_t* public_cap, cap_id_t* admin_cap,
		cap_id_t* binder_cap) {
	if (m == NULL || endpoint == CHANNEL_ID_INVALID || pid == PROCESS_PID_INVALID || self == CAP_ID_INVALID ||
			provider == CAP_ID_INVALID || provider_pid == PROCESS_PID_INVALID ||
			environment == ENVIRONMENT_ID_INVALID || bootstrap == PROCESS_PID_INVALID || public_cap == NULL ||
			admin_cap == NULL || binder_cap == NULL || public_cap == admin_cap || public_cap == binder_cap ||
			admin_cap == binder_cap || !identity_policy_valid(policy))
		return SYSCALL_STATUS_BAD_ARGUMENT;

	*public_cap = *admin_cap = *binder_cap = CAP_ID_INVALID;
	*m = (struct identity_manager){
		.endpoint = endpoint,
		.pid = pid,
		.self = self,
		.context_provider = provider,
		.context_provider_pid = provider_pid,
		.environment = environment,
		.next_object = IDENTITY_BINDER_OBJECT_ID + 1u,
		.revision = 1u,
		.policy = policy
	};

	syscall_status_t status = cap_publish(
			endpoint, IDENTITY_PUBLIC_OBJECT_ID, bootstrap, IDENTITY_PUBLIC_RIGHTS, CAP_ID_INVALID, public_cap);
	if (status == SYSCALL_STATUS_OK)
		status = cap_publish(
				endpoint, IDENTITY_ADMIN_OBJECT_ID, bootstrap, IDENTITY_ADMIN_RIGHTS, CAP_ID_INVALID, admin_cap);
	if (status == SYSCALL_STATUS_OK)
		status = cap_publish(
				endpoint, IDENTITY_BINDER_OBJECT_ID, bootstrap, IDENTITY_BINDER_RIGHTS, CAP_ID_INVALID, binder_cap);

	if (status != SYSCALL_STATUS_OK) {
		(void)cap_unpublish(endpoint, IDENTITY_PUBLIC_OBJECT_ID);
		(void)cap_unpublish(endpoint, IDENTITY_ADMIN_OBJECT_ID);
		(void)cap_unpublish(endpoint, IDENTITY_BINDER_OBJECT_ID);
		*public_cap = *admin_cap = *binder_cap = CAP_ID_INVALID;
		*m = (struct identity_manager){0};
	}
	return status;
}

void identity_manager_destroy(struct identity_manager* m) {
	if (m == NULL || m->endpoint == CHANNEL_ID_INVALID) return;
	state_lock(m);
	m->shutting_down = true;

	while (m->authorizations != NULL) remove_authorization(m, &m->authorizations);
	while (m->contexts != NULL) {
		struct identity_context_record* c = m->contexts;
		m->contexts = c->next;
		clear_binding(m, c, true);
		clear_binding(m, c, false);
		free(c);
	}

	(void)cap_unpublish(m->endpoint, IDENTITY_PUBLIC_OBJECT_ID);
	(void)cap_unpublish(m->endpoint, IDENTITY_ADMIN_OBJECT_ID);
	(void)cap_unpublish(m->endpoint, IDENTITY_BINDER_OBJECT_ID);
	free(m->policy);
	m->policy = NULL;
	if (m->authenticator != CAP_ID_INVALID) (void)cap_drop(m->authenticator);
	m->authenticator = CAP_ID_INVALID;
	(void)cap_drop(m->context_provider);
	(void)cap_drop(m->self);
	m->context_provider = m->self = CAP_ID_INVALID;
	m->endpoint = CHANNEL_ID_INVALID;
	state_unlock(m);
}
