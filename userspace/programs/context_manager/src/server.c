#include "server.h"

#include <stdlib.h>
#include <string.h>

#include <protocol/process_inspection.h>
#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <system/signal.h>
#include <system/thread.h>
#include <runtime/registry_publication.h>
#include <runtime/registry_shadow.h>

#define CONTEXT_MANAGER_PROTOCOL_VERSION_MAJOR 1u
#define CONTEXT_MANAGER_PROTOCOL_VERSION_MINOR 0u

static const struct registry_service_selector manager_selector = {
	.namespace_path = CONTEXT_MANAGER_NAMESPACE,
	.protocol = CONTEXT_MANAGER_PROTOCOL_NAME,
	.major = CONTEXT_MANAGER_PROTOCOL_VERSION_MAJOR,
	.minor = CONTEXT_MANAGER_PROTOCOL_VERSION_MINOR,
	.service = CONTEXT_MANAGER_SERVICE_NAME,
};

static const struct registry_service_selector inspection_selector = {
	.namespace_path = PROCESS_INSPECTION_NAMESPACE,
	.protocol = PROCESS_INSPECTION_PROTOCOL_NAME,
	.major = 1u,
	.minor = 0u,
	.service = PROCESS_INSPECTION_SERVICE_NAME,
};

struct inspection_record {
	uint64_t object;
	environment_id_t environment;
	cap_id_t transaction;
	cap_id_t source;
	struct inspection_record* next;
};

struct context_record {
	struct context_info info;
	uint64_t shadow_object;
	struct context_record* next;
};

struct environment_record {
	struct environment_info info;
	uint64_t shadow_object;
	cap_id_t domain;
	struct context_record* contexts;
	struct environment_record* next;
};

/* The Registry may be synchronously querying this dispatcher. Creation workers
 * never hold the state lock while making a Registry call. */
static bool state_locked;

static void state_lock(void) {
	while (__atomic_test_and_set(&state_locked, __ATOMIC_ACQUIRE)) __asm__ volatile("" ::: "memory");
}

static void state_unlock(void) {
	__atomic_clear(&state_locked, __ATOMIC_RELEASE);
}

static bool copy_name(char* out, const char* name) {
	const char* end = memchr(name, '\0', CONTEXT_MANAGER_NAME_MAX + 1u);
	if (end == NULL) return false;
	memset(out, 0, CONTEXT_MANAGER_NAME_MAX + 1u);
	memcpy(out, name, (size_t)(end - name));
	return true;
}

static bool rights_valid(cap_rights_t rights, cap_rights_t allowed) {
	return (rights & CAP_CALL) != 0u && (rights & ~allowed) == 0u;
}

static uint64_t allocate_id(struct context_manager* manager) {
	/* Never recycle routing IDs, including on a failed publication. */
	if (manager->next_id == UINT64_MAX) return 0u;
	return manager->next_id++;
}

static void reply(const struct cap_request* call, syscall_status_t status) {
	(void)channel_reply(call->call_id, NULL, 0u, status);
}

static bool reply_grant(const struct cap_request* call, cap_id_t capability) {
	const struct context_manager_cap_response response = {.capability = capability};
	return channel_reply(call->call_id, &response, sizeof(response), SYSCALL_STATUS_OK) == SYSCALL_STATUS_OK;
}

static bool require(const struct cap_request* call, cap_rights_t rights, size_t request_size, size_t response_size) {
	if ((call->rights & (CAP_CALL | rights)) != (CAP_CALL | rights)) {
		reply(call, SYSCALL_STATUS_DENIED);
		return false;
	}
	if (call->request_size != request_size || call->response_capacity < response_size) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return false;
	}
	return true;
}

static struct environment_record* find_environment(struct context_manager* manager, environment_id_t id) {
	for (struct environment_record* env = manager->environments; env != NULL; env = env->next)
		if (env->info.id == id) return env;
	return NULL;
}

static struct context_record** find_context_link(struct environment_record* env, context_id_t id) {
	struct context_record** cursor = &env->contexts;
	while (*cursor != NULL && (*cursor)->info.id != id) cursor = &(*cursor)->next;
	return cursor;
}

static syscall_status_t advertise_inspection(struct context_manager* manager) {
	struct registry_get_info_request request = {.header = {.op = REGISTRY_OP_GET_INFO}};
	struct registry_get_info_response info = {0};
	size_t received = 0u;
	syscall_status_t status =
			cap_call(registry_get_capability(), &request, sizeof(request), &info, sizeof(info), &received);
	if (status != SYSCALL_STATUS_OK || received != sizeof(info) || info.status != REGISTRY_STATUS_OK ||
			info.registry_pid == PROCESS_PID_INVALID)
		return SYSCALL_STATUS_FAILED;

	manager->registry_pid = info.registry_pid;
	manager->inspection_factory = allocate_id(manager);
	if (manager->inspection_factory == 0u) return SYSCALL_STATUS_FAILED;

	cap_id_t factory = CAP_ID_INVALID;
	status = cap_publish(manager->endpoint,
			manager->inspection_factory,
			manager->pid,
			REGISTRY_FACTORY_RIGHTS,
			CAP_ID_INVALID,
			&factory);
	if (status != SYSCALL_STATUS_OK) return status;

	struct registry_call_result result = registry_advertise_factory_in_scope(REGISTRY_SCOPE_GLOBAL,
			registry_get_publication_capability(),
			&inspection_selector,
			factory,
			PROCESS_INSPECTION_RIGHTS | CAP_DELEGATE,
			PROCESS_INSPECTION_RIGHTS);
	if (result.transport_status != SYSCALL_STATUS_OK || result.status != REGISTRY_STATUS_OK) {
		(void)cap_revoke(factory, 0u);
		(void)cap_unpublish(manager->endpoint, manager->inspection_factory);
		manager->inspection_factory = 0u;
		return SYSCALL_STATUS_FAILED;
	}

	return cap_drop(factory);
}

static void remove_context(
		struct context_manager* manager, struct environment_record* env, struct context_record** cursor) {
	struct context_record* ctx = *cursor;
	*cursor = ctx->next;
	env->info.context_count--;
	if (ctx->shadow_object != 0u) (void)cap_unpublish(manager->endpoint, ctx->shadow_object);
	free(ctx);
}

static void free_environment(struct context_manager* manager, struct environment_record* env) {
	struct environment_record** cursor = &manager->environments;
	while (*cursor != NULL && *cursor != env) cursor = &(*cursor)->next;
	if (*cursor == env) *cursor = env->next;

	while (env->contexts != NULL) remove_context(manager, env, &env->contexts);

	if (env->shadow_object != 0u) (void)cap_unpublish(manager->endpoint, env->shadow_object);
	if (env->domain != CAP_ID_INVALID && env->domain != manager->root_domain) (void)cap_drop(env->domain);
	free(env);
}

static void try_collect_environment(struct context_manager* manager, struct environment_record* env) {
	if (env->info.id == CONTEXT_MANAGER_HOST_ENVIRONMENT_ID || env->contexts != NULL) return;
	if (cap_unpublish_if_unused(manager->endpoint, env->info.id) != SYSCALL_STATUS_OK) return;
	free_environment(manager, env);
}

syscall_status_t context_manager_initialize(struct context_manager* manager, channel_id_t endpoint,
		cap_id_t root_domain, process_id_t init_pid, cap_id_t* out_manager, cap_id_t* out_host) {
	struct process_domain_info domain_info;
	struct environment_record* host;
	syscall_status_t status;
	if (out_manager == NULL || out_host == NULL || out_manager == out_host) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_manager = *out_host = CAP_ID_INVALID;
	if (manager == NULL || endpoint == CHANNEL_ID_INVALID || root_domain == CAP_ID_INVALID ||
			init_pid == PROCESS_PID_INVALID)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	*manager = (struct context_manager){
		.endpoint = endpoint, .root_domain = root_domain, .next_id = CONTEXT_MANAGER_HOST_ENVIRONMENT_ID + 1u
	};
	status = process_domain_get_info(root_domain, &domain_info);
	if (status != SYSCALL_STATUS_OK) return status;
	if (domain_info.id == PROCESS_DOMAIN_ID_INVALID || domain_info.parent_id != PROCESS_DOMAIN_ID_INVALID ||
			domain_info.state != PROCESS_DOMAIN_ACTIVE)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	host = calloc(1u, sizeof(*host));
	if (host == NULL) return SYSCALL_STATUS_FAILED;
	host->info.id = CONTEXT_MANAGER_HOST_ENVIRONMENT_ID;
	host->info.domain_id = domain_info.id;
	memcpy(host->info.name, "Host", sizeof("Host"));
	host->domain = root_domain;
	status = cap_publish(
			endpoint, CONTEXT_MANAGER_OBJECT_ID, init_pid, CONTEXT_MANAGER_FULL_RIGHTS, CAP_ID_INVALID, out_manager);
	if (status == SYSCALL_STATUS_OK) {
		status = cap_publish(endpoint, host->info.id, init_pid, ENVIRONMENT_FULL_RIGHTS, CAP_ID_INVALID, out_host);
		if (status != SYSCALL_STATUS_OK) (void)cap_unpublish(endpoint, CONTEXT_MANAGER_OBJECT_ID);
	}
	if (status != SYSCALL_STATUS_OK) {
		*out_manager = *out_host = CAP_ID_INVALID;
		free(host);
		return status;
	}
	manager->environments = host;
	return SYSCALL_STATUS_OK;
}

syscall_status_t context_manager_advertise(struct context_manager* manager) {
	struct self_info self = {0};
	cap_id_t service_cap = CAP_ID_INVALID;
	struct registry_call_result result;
	syscall_status_t status;
	if (manager == NULL || manager->endpoint == CHANNEL_ID_INVALID || manager->advertised)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	status = process_self_info(&self);
	if (status != SYSCALL_STATUS_OK) return status;
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (self.pid == PROCESS_PID_INVALID) return SYSCALL_STATUS_FAILED;

	/* Publish a separate root grant, not a child of init's administrative grant. */
	status = cap_publish(manager->endpoint,
			CONTEXT_MANAGER_OBJECT_ID,
			self.pid,
			CONTEXT_MANAGER_CLIENT_RIGHTS | CAP_DELEGATE,
			CAP_ID_INVALID,
			&service_cap);
	if (status != SYSCALL_STATUS_OK) return status;
	result = registry_advertise(&manager_selector, service_cap, CONTEXT_MANAGER_CLIENT_RIGHTS);
	manager->advertised = result.status == REGISTRY_STATUS_OK && result.transport_status == SYSCALL_STATUS_OK;
	if (!manager->advertised) {
		/* Revoke rather than drop on failure: no delegated grant should survive. */
		(void)cap_revoke(service_cap, 0u);
		return result.transport_status != SYSCALL_STATUS_OK ? result.transport_status : SYSCALL_STATUS_FAILED;
	}
	return cap_drop(service_cap);
}

struct shadow_creation_job {
	struct context_manager* manager;
	channel_id_t endpoint;
	cap_id_t allocator;
	cap_id_t anchor;
	cap_id_t grant;
	cap_call_id_t call;
	process_id_t caller;
	environment_id_t parent;
	struct environment_record* environment;
	struct context_record* context;
};

/* An anchor is a separate Context Manager object derived from the exact initial scope grant.
 * Retaining it in the Registry cannot keep the scope's ordinary grants alive. */
static syscall_status_t publish_shadow_anchor(
		struct context_manager* manager, cap_id_t grant, uint64_t* object, cap_id_t* anchor) {
	*object = allocate_id(manager);
	if (*object == 0u) return SYSCALL_STATUS_FAILED;
	syscall_status_t status = cap_publish(
			manager->endpoint, *object, manager->pid, REGISTRY_SHADOW_ANCHOR_RIGHTS | CAP_DELEGATE, grant, anchor);
	if (status != SYSCALL_STATUS_OK) *object = 0u;
	return status;
}

static void shadow_creation_worker(const struct shadow_creation_job* job) {
	bool environment = job->environment != NULL;
	environment_id_t env_id = environment ? job->environment->info.id : job->parent;
	context_id_t ctx_id = environment ? CONTEXT_ID_INVALID : job->context->info.id;
	uint64_t object = environment ? env_id : ctx_id;
	uint64_t anchor_object = environment ? job->environment->shadow_object : job->context->shadow_object;
	struct context_manager_create_response response = {.capability = job->grant};
	struct registry_call_result result = registry_create_shadow(job->allocator,
			environment ? REGISTRY_SCOPE_ENVIRONMENT : REGISTRY_SCOPE_CONTEXT,
			env_id,
			ctx_id,
			job->caller,
			job->anchor,
			&response.shadow);
	/* The catalogue lock keeps the new entry private until the creation reply succeeds. */
	state_lock();
	struct context_manager* manager = job->manager;
	struct environment_record* parent = environment ? NULL : find_environment(manager, env_id);
	bool valid = false;
	bool commit = result.status == REGISTRY_STATUS_OK && manager->endpoint == job->endpoint &&
	              (environment || parent != NULL) && cap_valid(job->anchor, &valid) == SYSCALL_STATUS_OK && valid;
	/* The dispatcher can receive the last-grant notification while the Registry call is in progress. */
	if (commit && !environment && cap_unpublish_if_unused(job->endpoint, ctx_id) == SYSCALL_STATUS_OK) commit = false;
	if (commit) {
		if (environment) {
			job->environment->next = manager->environments;
			manager->environments = job->environment;
		}
		else {
			job->context->next = parent->contexts;
			parent->contexts = job->context;
			parent->info.context_count++;
		}
		commit = channel_reply(job->call, &response, sizeof(response), SYSCALL_STATUS_OK) == SYSCALL_STATUS_OK;
		if (!commit && !environment) {
			parent->contexts = job->context->next;
			parent->info.context_count--;
		}
	}
	else (void)channel_reply(job->call, NULL, 0u, SYSCALL_STATUS_FAILED);
	if (!commit) {
		(void)cap_unpublish(job->endpoint, object);
		(void)cap_unpublish(job->endpoint, anchor_object);
		if (environment) {
			job->environment->shadow_object = 0u;
			free_environment(manager, job->environment);
		}
		else free(job->context);
	}
	(void)cap_drop(job->anchor);
	state_unlock();
	thread_exit(0u);
}

static syscall_status_t start_shadow_creation(struct context_manager* manager, const struct cap_request* call,
		cap_id_t grant, struct environment_record* environment, struct context_record* context,
		environment_id_t parent) {
	struct shadow_creation_job job = {
		.manager = manager,
		.endpoint = manager->endpoint,
		.allocator = manager->shadow_allocator,
		.grant = grant,
		.call = call->call_id,
		.caller = call->caller,
		.parent = parent,
		.environment = environment,
		.context = context
	};
	uint64_t* object = environment != NULL ? &environment->shadow_object : &context->shadow_object;
	syscall_status_t status = publish_shadow_anchor(manager, grant, object, &job.anchor);
	if (status != SYSCALL_STATUS_OK) return status;
	status = process_spawn_detached_thread(
			manager->self, (uintptr_t)shadow_creation_worker, &job, sizeof(job), NULL, 0u);
	if (status != SYSCALL_STATUS_OK) {
		(void)cap_unpublish(manager->endpoint, *object);
		*object = 0u;
	}
	return status;
}

static void create_environment(struct context_manager* manager, const struct cap_request* call, const void* data) {
	struct context_manager_create_environment_request req;
	struct process_domain_info info;
	struct environment_record* env;
	cap_id_t grant = CAP_ID_INVALID;
	syscall_status_t status;
	if (!require(call, CAP_ALLOCATE, sizeof(req), sizeof(struct context_manager_create_response))) return;
	memcpy(&req, data, sizeof(req));
	env = calloc(1u, sizeof(*env));
	if (env == NULL) {
		reply(call, SYSCALL_STATUS_FAILED);
		return;
	}
	if (!copy_name(env->info.name, req.name)) {
		status = SYSCALL_STATUS_BAD_ARGUMENT;
		goto failed;
	}
	env->info.id = allocate_id(manager);
	if (env->info.id == ENVIRONMENT_ID_INVALID) {
		status = SYSCALL_STATUS_FAILED;
		goto failed;
	}
	status = process_domain_create(manager->root_domain, &env->domain);
	if (status != SYSCALL_STATUS_OK) goto failed;
	status = process_domain_get_info(env->domain, &info);
	if (status != SYSCALL_STATUS_OK) goto failed;
	env->info.domain_id = info.id;
	status =
			cap_publish(manager->endpoint, env->info.id, call->caller, ENVIRONMENT_FULL_RIGHTS, CAP_ID_INVALID, &grant);
	if (status != SYSCALL_STATUS_OK) goto failed;
	status = start_shadow_creation(manager, call, grant, env, NULL, ENVIRONMENT_ID_INVALID);
	if (status == SYSCALL_STATUS_OK) return;
	(void)cap_unpublish(manager->endpoint, env->info.id);
failed:
	free_environment(manager, env);
	reply(call, status);
}

static void create_context(struct context_manager* manager, struct environment_record* env,
		const struct cap_request* call, const void* data) {
	struct environment_create_context_request req;
	struct context_record* ctx;
	cap_id_t grant = CAP_ID_INVALID;
	if (!require(call, CAP_ALLOCATE | CAP_DERIVE, sizeof(req), sizeof(struct context_manager_create_response))) return;
	memcpy(&req, data, sizeof(req));
	if (!rights_valid(req.default_rights, CONTEXT_FULL_RIGHTS)) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	ctx = calloc(1u, sizeof(*ctx));
	if (ctx == NULL) {
		reply(call, SYSCALL_STATUS_FAILED);
		return;
	}
	if (!copy_name(ctx->info.name, req.name)) {
		free(ctx);
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	ctx->info.id = allocate_id(manager);
	ctx->info.environment_id = env->info.id;
	ctx->info.default_rights = req.default_rights;
	if (ctx->info.id == CONTEXT_ID_INVALID) {
		free(ctx);
		reply(call, SYSCALL_STATUS_FAILED);
		return;
	}
	/* Endpoint ownership authorizes the manager to use the exact incoming
	 * environment grant. Publication rechecks that grant and CAP_DERIVE. */
	syscall_status_t status =
			cap_publish(manager->endpoint, ctx->info.id, call->caller, CONTEXT_FULL_RIGHTS, call->cap_id, &grant);
	if (status != SYSCALL_STATUS_OK) {
		free(ctx);
		reply(call, status);
		return;
	}
	status = start_shadow_creation(manager, call, grant, NULL, ctx, env->info.id);
	if (status != SYSCALL_STATUS_OK) {
		(void)cap_unpublish(manager->endpoint, ctx->info.id);
		free(ctx);
		reply(call, SYSCALL_STATUS_FAILED);
	}
}

static void list_contexts(struct environment_record* env, const struct cap_request* call, const void* data) {
	struct environment_list_contexts_request req;
	if (!require(call, CAP_READ, sizeof(req), 0u)) return;
	memcpy(&req, data, sizeof(req));
	if (req.capacity > CAP_MAX_RESPONSE_SIZE / sizeof(struct context_info) ||
			req.capacity > call->response_capacity / sizeof(struct context_info)) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	size_t count = req.offset < env->info.context_count ? (size_t)(env->info.context_count - req.offset) : 0u;
	if (count > req.capacity) count = (size_t)req.capacity;
	if (count == 0u) {
		reply(call, SYSCALL_STATUS_OK);
		return;
	}
	struct context_info* entries = calloc(count, sizeof(*entries));
	if (entries == NULL) {
		reply(call, SYSCALL_STATUS_FAILED);
		return;
	}
	struct context_record* ctx = env->contexts;
	for (uint64_t i = 0u; i < req.offset && ctx != NULL; i++) ctx = ctx->next;
	for (size_t i = 0u; i < count; i++, ctx = ctx->next) entries[i] = ctx->info;
	(void)channel_reply(call->call_id, entries, count * sizeof(*entries), SYSCALL_STATUS_OK);
	free(entries);
}

static void acquire_context(struct context_manager* manager, struct environment_record* env,
		const struct cap_request* call, const void* data) {
	struct environment_acquire_context_request req;
	cap_id_t grant = CAP_ID_INVALID;
	if (!require(call, CAP_MANAGE | CAP_DERIVE, sizeof(req), sizeof(struct context_manager_cap_response))) return;
	memcpy(&req, data, sizeof(req));
	if (!rights_valid(req.rights, CONTEXT_FULL_RIGHTS)) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	struct context_record* ctx = *find_context_link(env, req.id);
	if (ctx == NULL) {
		reply(call, SYSCALL_STATUS_UNAVAILABLE);
		return;
	}
	syscall_status_t status =
			cap_publish(manager->endpoint, ctx->info.id, call->caller, req.rights, call->cap_id, &grant);
	if (status != SYSCALL_STATUS_OK) {
		reply(call, status);
		return;
	}
	if (!reply_grant(call, grant)) (void)cap_revoke(grant, 0u);
}

static void acquire_domain(struct environment_record* env, const struct cap_request* call, const void* data) {
	struct environment_acquire_domain_request req;
	cap_id_t grant = CAP_ID_INVALID;
	if (!require(call, CAP_MANAGE, sizeof(req), sizeof(struct context_manager_cap_response))) return;
	memcpy(&req, data, sizeof(req));
	if (!rights_valid(req.rights, PROCESS_DOMAIN_FULL_RIGHTS)) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	syscall_status_t status = cap_delegate(env->domain, call->caller, req.rights, &grant);
	if (status != SYSCALL_STATUS_OK) {
		reply(call, status);
		return;
	}
	if (!reply_grant(call, grant)) (void)cap_revoke(grant, 0u);
}

/* Generic issuance, not an elevation policy. The caller must already hold
 * management rights on this exact context object. */
static void issue_context(struct context_manager* manager, const struct context_record* ctx,
		const struct cap_request* call, const void* data) {
	struct context_issue_request req;
	if (!require(call, CAP_MANAGE | CAP_DELEGATE, sizeof(req), sizeof(struct context_manager_cap_response))) return;
	memcpy(&req, data, sizeof(req));
	bool valid = false;
	syscall_status_t status = process_validate_delegated_capability(
			manager->self, req.parent, CAP_DERIVE, call->caller, CAP_ID_INVALID, &valid);
	if (status != SYSCALL_STATUS_OK || !valid) {
		reply(call, SYSCALL_STATUS_DENIED);
		return;
	}
	cap_id_t guard = CAP_ID_INVALID, grant = CAP_ID_INVALID;
	cap_rights_t allowed = CONTEXT_DEFAULT_RIGHTS & ctx->info.default_rights & call->rights;
	if (req.target == PROCESS_PID_INVALID || !rights_valid(req.rights, allowed)) {
		status = SYSCALL_STATUS_BAD_ARGUMENT;
		goto done;
	}
	cap_rights_t guard_rights = req.rights | CAP_MANAGE;
	status = cap_delegate(call->cap_id, manager->pid, guard_rights, &guard);
	if (status != SYSCALL_STATUS_OK) goto done;
	status = cap_publish(manager->endpoint, ctx->info.id, req.target, req.rights, req.parent, &grant);
	if (status != SYSCALL_STATUS_OK) goto done;
	if (process_validate_capability(manager->self, guard, guard_rights, &valid) != SYSCALL_STATUS_OK || !valid ||
			process_validate_capability(manager->self, req.parent, CAP_DERIVE, &valid) != SYSCALL_STATUS_OK || !valid) {
		status = SYSCALL_STATUS_DENIED;
		goto done;
	}
	/* Dropping the temporary proof preserves the issued grant beneath the
	 * caller's original lifetime parent. */
	if (cap_drop(req.parent) != SYSCALL_STATUS_OK) {
		status = SYSCALL_STATUS_DENIED;
		goto done;
	}
	(void)cap_drop(guard);
	if (!reply_grant(call, grant)) (void)cap_revoke(grant, 0u);
	return;
done:
	if (grant != CAP_ID_INVALID) (void)cap_revoke(grant, 0u);
	if (guard != CAP_ID_INVALID) (void)cap_drop(guard);
	(void)cap_drop(req.parent);
	reply(call, status);
}

struct inspection_job {
	struct context_manager* manager;
	struct cap_request call;
	struct registry_factory_acquire_request request;
};

static void inspection_acquire_worker(const struct inspection_job* job) {
	struct context_manager* manager = job->manager;
	struct context_manager_request_header info_request = {.op = CONTEXT_OP_INFO};
	struct context_info info = {0};
	size_t size = 0u;
	bool valid = false;

	syscall_status_t status = process_validate_delegated_capability(manager->self,
			job->request.context_cap,
			REGISTRY_FACTORY_CONTEXT_RIGHTS,
			job->call.caller,
			CAP_ID_INVALID,
			&valid);
	if (status == SYSCALL_STATUS_OK && valid)
		status = cap_call(job->request.context_cap, &info_request, sizeof(info_request), &info, sizeof(info), &size);
	if (status != SYSCALL_STATUS_OK || !valid || size != sizeof(info)) status = SYSCALL_STATUS_DENIED;

	state_lock();
	struct inspection_record* record = NULL;
	cap_id_t grant = CAP_ID_INVALID;
	struct environment_record* env = find_environment(manager, info.environment_id);

	if (status == SYSCALL_STATUS_OK && (env == NULL || *find_context_link(env, info.id) == NULL))
		status = SYSCALL_STATUS_DENIED;

	if (status == SYSCALL_STATUS_OK) {
		record = calloc(1u, sizeof(*record));
		if (record == NULL) status = SYSCALL_STATUS_FAILED;
	}

	if (status == SYSCALL_STATUS_OK) {
		record->object = allocate_id(manager);
		record->environment = info.environment_id;
		record->transaction = job->request.context_cap;
		if (record->object == 0u) status = SYSCALL_STATUS_FAILED;
		else
			status = cap_publish(manager->endpoint,
					record->object,
					manager->pid,
					PROCESS_INSPECTION_RIGHTS | CAP_DELEGATE,
					job->request.context_cap,
					&record->source);
	}

	if (status == SYSCALL_STATUS_OK)
		status = cap_delegate(record->source, job->call.caller, job->request.rights, &grant);

	if (status == SYSCALL_STATUS_OK) {
		record->next = manager->inspections;
		manager->inspections = record;
		struct registry_factory_acquire_response response = {.capability = grant};
		if (channel_reply(job->call.call_id, &response, sizeof(response), SYSCALL_STATUS_OK) == SYSCALL_STATUS_OK) {
			state_unlock();
			thread_exit(0u);
		}
		manager->inspections = record->next;
	}
	else reply(&job->call, status);

	if (grant != CAP_ID_INVALID) (void)cap_revoke(grant, 0u);

	if (record != NULL) {
		if (record->object != 0u) (void)cap_unpublish(manager->endpoint, record->object);
		free(record);
	}

	(void)cap_drop(job->request.context_cap);
	state_unlock();
	thread_exit(0u);
}

static void inspection_factory(struct context_manager* manager, const struct cap_request* call, const void* data) {
	if (call->caller != manager->registry_pid || (call->rights & CAP_CALL) == 0u) {
		reply(call, SYSCALL_STATUS_DENIED);
		return;
	}

	uint32_t op;
	memcpy(&op, data, sizeof(op));
	if (op == REGISTRY_FACTORY_OP_FINISH && call->request_size == sizeof(struct registry_factory_finish_request)) {
		struct registry_factory_finish_request request;
		memcpy(&request, data, sizeof(request));

		for (struct inspection_record* record = manager->inspections; record != NULL; record = record->next) {
			if (record->transaction != request.context_cap) continue;
			syscall_status_t status = cap_drop(record->source);
			if (status == SYSCALL_STATUS_OK) {
				record->source = CAP_ID_INVALID;
				status = cap_drop(record->transaction);
				if (status == SYSCALL_STATUS_OK) record->transaction = CAP_ID_INVALID;
			}
			if (status != SYSCALL_STATUS_OK) {
				reply(call, status);
				return;
			}
			break;
		}

		reply(call, SYSCALL_STATUS_OK);
		return;
	}
	if (op != REGISTRY_FACTORY_OP_ACQUIRE || call->request_size != sizeof(struct registry_factory_acquire_request) ||
			call->response_capacity < sizeof(struct registry_factory_acquire_response)) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	struct inspection_job job = {.manager = manager, .call = *call};
	memcpy(&job.request, data, sizeof(job.request));
	if (job.request.context_cap == CAP_ID_INVALID || job.request.rights != (PROCESS_INSPECTION_RIGHTS | CAP_DELEGATE)) {
		reply(call, SYSCALL_STATUS_DENIED);
		return;
	}
	/* A Registry that disappears before FINISH can leave a source grant with no
	 * descendants. Collect those abandoned transactions on the next acquisition. */
	size_t pending = 0u;
	struct inspection_record** cursor = &manager->inspections;
	while (*cursor != NULL) {
		struct inspection_record* record = *cursor;
		if (record->source != CAP_ID_INVALID && cap_revoke_if_unused(record->source) == SYSCALL_STATUS_OK) {
			*cursor = record->next;
			(void)cap_unpublish(manager->endpoint, record->object);
			if (record->transaction != CAP_ID_INVALID) (void)cap_drop(record->transaction);
			free(record);
			continue;
		}
		if (record->source != CAP_ID_INVALID) pending++;
		cursor = &record->next;
	}
	if (pending >= 64u) {
		(void)cap_drop(job.request.context_cap);
		reply(call, SYSCALL_STATUS_UNAVAILABLE);
		return;
	}

	syscall_status_t status = process_spawn_detached_thread(
			manager->self, (uintptr_t)inspection_acquire_worker, &job, sizeof(job), NULL, 0u);
	if (status != SYSCALL_STATUS_OK) {
		(void)cap_drop(job.request.context_cap);
		reply(call, status);
	}
}

/* Resolve a descendant by walking parent IDs within the authorized subtree,
 * then acquire only direct children. The fixed bound fails closed for unusually
 * deep trees and prevents unbounded allocation from an untrusted filter. */
static syscall_status_t inspection_domain(cap_id_t root, process_domain_id_t target, cap_id_t* out) {
	struct process_domain_info root_info;
	syscall_status_t status = process_domain_get_info(root, &root_info);
	if (status != SYSCALL_STATUS_OK) return status;
	*out = CAP_ID_INVALID;
	if (target == PROCESS_DOMAIN_ID_INVALID || target == root_info.id) return SYSCALL_STATUS_OK;
	process_domain_id_t path[128];
	size_t depth = 0u;
	process_domain_id_t current = target;
	while (current != root_info.id) {
		if (depth == sizeof(path) / sizeof(path[0])) return SYSCALL_STATUS_UNAVAILABLE;
		path[depth++] = current;
		bool found = false;
		for (size_t offset = 0u;; offset += 32u) {
			struct process_domain_info page[32];
			size_t count = 0u;
			status = process_domain_list_children(root, true, offset, page, 32u, &count);
			if (status != SYSCALL_STATUS_OK) return status;
			for (size_t i = 0u; i < count; i++) {
				if (page[i].id == current) {
					current = page[i].parent_id;
					found = true;
					break;
				}
			}
			if (found || count < 32u) break;
			if (offset > SIZE_MAX - 32u) return SYSCALL_STATUS_FAILED;
		}
		if (!found || current == PROCESS_DOMAIN_ID_INVALID) return SYSCALL_STATUS_DENIED;
	}
	cap_id_t parent = root;
	while (depth != 0u) {
		cap_id_t child = CAP_ID_INVALID;
		status = process_domain_acquire_child(parent, path[--depth], CAP_CALL | CAP_READ | CAP_MANAGE, &child);
		if (parent != root) (void)cap_drop(parent);
		if (status != SYSCALL_STATUS_OK) return status;
		parent = child;
	}
	*out = parent;
	return SYSCALL_STATUS_OK;
}

static void inspection_list(struct context_manager* manager, struct inspection_record* record,
		const struct cap_request* call, const void* data) {
	struct process_inspection_list_request request;
	if (!require(call, CAP_READ, sizeof(request), 0u)) return;
	memcpy(&request, data, sizeof(request));
	if (request.op != PROCESS_INSPECTION_OP_LIST || request.recursive > 1u || request.offset > SIZE_MAX ||
			request.capacity > CAP_MAX_RESPONSE_SIZE / sizeof(struct process_domain_process_info) ||
			request.capacity > call->response_capacity / sizeof(struct process_domain_process_info)) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	struct environment_record* scope = find_environment(manager, record->environment);
	if (scope == NULL) {
		reply(call, SYSCALL_STATUS_UNAVAILABLE);
		return;
	}
	if (request.environment != ENVIRONMENT_ID_INVALID) {
		if (scope->info.id != CONTEXT_MANAGER_HOST_ENVIRONMENT_ID && request.environment != scope->info.id) {
			reply(call, SYSCALL_STATUS_DENIED);
			return;
		}
		scope = find_environment(manager, request.environment);
		if (scope == NULL) {
			reply(call, SYSCALL_STATUS_UNAVAILABLE);
			return;
		}
	}
	cap_id_t domain = CAP_ID_INVALID;
	syscall_status_t status = inspection_domain(scope->domain, request.domain, &domain);
	if (status != SYSCALL_STATUS_OK) {
		reply(call, status);
		return;
	}
	struct process_domain_process_info* entries = NULL;
	if (request.capacity != 0u) entries = calloc((size_t)request.capacity, sizeof(*entries));
	if (request.capacity != 0u && entries == NULL) status = SYSCALL_STATUS_FAILED;
	size_t count = 0u;
	if (status == SYSCALL_STATUS_OK)
		status = process_domain_list_processes(domain == CAP_ID_INVALID ? scope->domain : domain,
				request.recursive != 0u,
				(size_t)request.offset,
				entries,
				(size_t)request.capacity,
				&count);
	if (domain != CAP_ID_INVALID) (void)cap_drop(domain);
	if (status == SYSCALL_STATUS_OK)
		(void)channel_reply(call->call_id, entries, count * sizeof(*entries), SYSCALL_STATUS_OK);
	else reply(call, status);
	free(entries);
}

void context_manager_dispatch(struct context_manager* manager, const struct cap_request* call, const void* data) {
	struct context_manager_request_header header;
	if (manager == NULL || call == NULL) return;
	if (data == NULL || call->request_size < sizeof(header) || call->caller == PROCESS_PID_INVALID ||
			call->cap_id == CAP_ID_INVALID) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	memcpy(&header, data, sizeof(header));
	if (manager->inspection_factory != 0u && call->object_id == manager->inspection_factory) {
		inspection_factory(manager, call, data);
		return;
	}
	for (struct inspection_record* record = manager->inspections; record != NULL; record = record->next) {
		if (record->object != call->object_id) continue;
		inspection_list(manager, record, call, data);
		return;
	}
	if (call->object_id == CONTEXT_MANAGER_OBJECT_ID) {
		if (header.op == CONTEXT_MANAGER_OP_CREATE_ENVIRONMENT) create_environment(manager, call, data);
		else reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	struct environment_record* env = find_environment(manager, call->object_id);
	if (env != NULL) {
		switch (header.op) {
		case ENVIRONMENT_OP_INFO:
			if (require(call, CAP_READ, sizeof(header), sizeof(env->info)))
				(void)channel_reply(call->call_id, &env->info, sizeof(env->info), SYSCALL_STATUS_OK);
			break;
		case ENVIRONMENT_OP_CREATE_CONTEXT:
			create_context(manager, env, call, data);
			break;
		case ENVIRONMENT_OP_LIST_CONTEXTS:
			list_contexts(env, call, data);
			break;
		case ENVIRONMENT_OP_ACQUIRE_CONTEXT:
			acquire_context(manager, env, call, data);
			break;
		case ENVIRONMENT_OP_ACQUIRE_DOMAIN:
			acquire_domain(env, call, data);
			break;
		default:
			reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
			break;
		}
		return;
	}
	for (env = manager->environments; env != NULL; env = env->next) {
		struct context_record* ctx = *find_context_link(env, call->object_id);
		if (ctx == NULL) continue;
		if (header.op == CONTEXT_OP_ISSUE) issue_context(manager, ctx, call, data);
		else if (header.op != CONTEXT_OP_INFO) reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		else if (require(call, CAP_READ, sizeof(header), sizeof(ctx->info)))
			(void)channel_reply(call->call_id, &ctx->info, sizeof(ctx->info), SYSCALL_STATUS_OK);
		return;
	}
	reply(call, SYSCALL_STATUS_UNAVAILABLE);
}

void context_manager_handle_event(struct context_manager* manager, const struct channel_event* event) {
	if (manager == NULL || event == NULL || event->type != CHANNEL_EVENT_CAP_ZERO_GRANTS) return;

	struct inspection_record** inspection = &manager->inspections;
	while (*inspection != NULL) {
		struct inspection_record* record = *inspection;
		if (record->object == event->object_id &&
				cap_unpublish_if_unused(manager->endpoint, record->object) == SYSCALL_STATUS_OK) {
			*inspection = record->next;

			if (record->source != CAP_ID_INVALID) (void)cap_drop(record->source);
			if (record->transaction != CAP_ID_INVALID) (void)cap_drop(record->transaction);

			free(record);
			return;
		}
		inspection = &record->next;
	}

	struct environment_record* env = find_environment(manager, event->object_id);
	if (env != NULL) {
		try_collect_environment(manager, env);
		return;
	}

	for (env = manager->environments; env != NULL; env = env->next) {
		struct context_record** cursor = find_context_link(env, event->object_id);
		if (*cursor == NULL) continue;

		if (cap_unpublish_if_unused(manager->endpoint, event->object_id) == SYSCALL_STATUS_OK) {
			remove_context(manager, env, cursor);
			try_collect_environment(manager, env);
		}
		return;
	}
}

void context_manager_destroy(struct context_manager* manager) {
	if (manager == NULL) return;

	/* The registry can be waiting for a context info call. Do not call
	 * back into it here, unpublication and endpoint teardown invalidate the
	 * service grant and the registry retires the advertisement. */
	while (manager->inspections != NULL) {
		struct inspection_record* record = manager->inspections;
		manager->inspections = record->next;

		(void)cap_unpublish(manager->endpoint, record->object);
		if (record->source != CAP_ID_INVALID) (void)cap_drop(record->source);
		if (record->transaction != CAP_ID_INVALID) (void)cap_drop(record->transaction);
		free(record);
	}

	if (manager->inspection_factory != 0u) (void)cap_unpublish(manager->endpoint, manager->inspection_factory);

	while (manager->environments != NULL) {
		struct environment_record* env = manager->environments;
		for (struct context_record* ctx = env->contexts; ctx != NULL; ctx = ctx->next)
			(void)cap_unpublish(manager->endpoint, ctx->info.id);
		(void)cap_unpublish(manager->endpoint, env->info.id);
		free_environment(manager, env);
	}

	(void)cap_unpublish(manager->endpoint, CONTEXT_MANAGER_OBJECT_ID);
	if (manager->root_domain != CAP_ID_INVALID) (void)cap_drop(manager->root_domain);
	if (manager->shadow_allocator != CAP_ID_INVALID) (void)cap_drop(manager->shadow_allocator);
	if (manager->self != CAP_ID_INVALID) (void)cap_drop(manager->self);
	*manager = (struct context_manager){0};
}

int context_manager_server_run(process_id_t init_pid, cap_id_t root_domain, cap_id_t ready, cap_id_t shadow_allocator) {
	/* Workers can complete concurrently with shutdown. Keep the storage valid
	 * until process teardown, and clear it under the state lock. */
	static struct context_manager manager;
	struct self_info self = {0};
	channel_id_t endpoint = CHANNEL_ID_INVALID;
	cap_id_t activity = CAP_ID_INVALID;
	cap_id_t manager_cap = CAP_ID_INVALID;
	cap_id_t host_cap = CAP_ID_INVALID;
	cap_id_t host_shadow = CAP_ID_INVALID;
	cap_id_t host_anchor = CAP_ID_INVALID;
	static uint8_t buffer[CAP_MAX_REQUEST_SIZE];
	struct signal_send_response response;
	if (channel_create(&endpoint, &activity) != SYSCALL_STATUS_OK) goto failed_init;
	if (context_manager_initialize(&manager, endpoint, root_domain, init_pid, &manager_cap, &host_cap) !=
			SYSCALL_STATUS_OK)
		goto failed_init;
	manager.shadow_allocator = shadow_allocator;
	shadow_allocator = CAP_ID_INVALID;
	if (process_self_info(&self) != SYSCALL_STATUS_OK) goto failed;
	manager.self = self.self_cap;
	manager.pid = self.pid;
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	if (manager.self == CAP_ID_INVALID || manager.pid == PROCESS_PID_INVALID) goto failed;
	/* Host is created before init installs the trusted Context Manager provider.
	 * The allocation RPC never calls back into this provider. */
	if (publish_shadow_anchor(&manager, host_cap, &manager.environments->shadow_object, &host_anchor) !=
			SYSCALL_STATUS_OK)
		goto failed;
	struct registry_call_result shadow = registry_create_shadow(manager.shadow_allocator,
			REGISTRY_SCOPE_ENVIRONMENT,
			CONTEXT_MANAGER_HOST_ENVIRONMENT_ID,
			CONTEXT_ID_INVALID,
			init_pid,
			host_anchor,
			&host_shadow);
	(void)cap_drop(host_anchor);
	if (shadow.status != REGISTRY_STATUS_OK || context_manager_advertise(&manager) != SYSCALL_STATUS_OK ||
			advertise_inspection(&manager) != SYSCALL_STATUS_OK)
		goto failed;
	if (signal_send(ready, manager_cap, host_cap, host_shadow, 0u, SIGNAL_SEND_FLAG_NONE, &response) !=
			SYSCALL_STATUS_OK)
		goto failed;
	(void)cap_drop(ready);
	ready = CAP_ID_INVALID;
	for (;;) {
		bool received;
		do {
			struct cap_request call;
			if (channel_recv(endpoint, &call, buffer, sizeof(buffer), &received) != SYSCALL_STATUS_OK) goto failed;
			if (received) {
				state_lock();
				context_manager_dispatch(&manager, &call, buffer);
				state_unlock();
			}
		} while (received);
		do {
			struct channel_event event;
			if (channel_event_recv(endpoint, &event, &received) != SYSCALL_STATUS_OK) goto failed;
			if (received) {
				state_lock();
				context_manager_handle_event(&manager, &event);
				state_unlock();
			}
		} while (received);
		struct signal_message message;
		if (signal_wait(activity, &message) != SYSCALL_STATUS_OK) goto failed;
	}
failed:
	state_lock();
	context_manager_destroy(&manager);
	state_unlock();
	root_domain = CAP_ID_INVALID;
failed_init:
	if (shadow_allocator != CAP_ID_INVALID) (void)cap_drop(shadow_allocator);
	if (root_domain != CAP_ID_INVALID) (void)cap_drop(root_domain);
	if (ready != CAP_ID_INVALID) (void)cap_drop(ready);
	if (endpoint != CHANNEL_ID_INVALID) (void)channel_destroy(endpoint);
	if (activity != CAP_ID_INVALID) (void)cap_drop(activity);
	return 1;
}
