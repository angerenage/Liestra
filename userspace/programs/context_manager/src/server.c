#include "server.h"

#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <system/signal.h>
#include <runtime/registry_publication.h>

#define CONTEXT_MANAGER_PROTOCOL_VERSION_MAJOR 1u
#define CONTEXT_MANAGER_PROTOCOL_VERSION_MINOR 0u

static const struct registry_service_selector manager_selector = {
	.namespace_path = CONTEXT_MANAGER_NAMESPACE,
	.protocol = CONTEXT_MANAGER_PROTOCOL_NAME,
	.major = CONTEXT_MANAGER_PROTOCOL_VERSION_MAJOR,
	.service = CONTEXT_MANAGER_SERVICE_NAME,
};

struct context_record {
	struct context_info info;
	bool published;
	struct context_record* next;
};

struct environment_record {
	struct environment_info info;
	cap_id_t domain;
	struct context_record* contexts;
	struct environment_record* next;
};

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

static struct context_record* find_context(struct environment_record* env, context_id_t id) {
	for (struct context_record* ctx = env->contexts; ctx != NULL; ctx = ctx->next)
		if (ctx->info.id == id) return ctx;
	return NULL;
}

static void free_environment(struct context_manager* manager, struct environment_record* env) {
	struct environment_record** cursor = &manager->environments;
	while (*cursor != NULL && *cursor != env) cursor = &(*cursor)->next;
	if (*cursor == env) *cursor = env->next;
	while (env->contexts != NULL) {
		struct context_record* ctx = env->contexts;
		env->contexts = ctx->next;
		free(ctx);
	}
	if (env->domain != CAP_ID_INVALID && env->domain != manager->root_domain) (void)cap_drop(env->domain);
	free(env);
}

static void try_collect_environment(struct context_manager* manager, struct environment_record* env) {
	if (env->info.id == CONTEXT_MANAGER_HOST_ENVIRONMENT_ID) return;
	for (struct context_record* ctx = env->contexts; ctx != NULL; ctx = ctx->next)
		if (ctx->published) return;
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
	result = registry_advertise(
			&manager_selector, CONTEXT_MANAGER_PROTOCOL_VERSION_MINOR, service_cap, CONTEXT_MANAGER_CLIENT_RIGHTS);
	manager->advertised = result.status == REGISTRY_STATUS_OK && result.transport_status == SYSCALL_STATUS_OK;
	if (!manager->advertised) {
		/* Revoke rather than drop on failure: no delegated grant should survive. */
		(void)cap_revoke(service_cap, 0u);
		return result.transport_status != SYSCALL_STATUS_OK ? result.transport_status : SYSCALL_STATUS_FAILED;
	}
	return cap_drop(service_cap);
}

static void create_environment(struct context_manager* manager, const struct cap_request* call, const void* data) {
	struct context_manager_create_environment_request req;
	struct process_domain_info info;
	struct environment_record* env;
	cap_id_t grant = CAP_ID_INVALID;
	syscall_status_t status;
	if (!require(call, CAP_ALLOCATE, sizeof(req), sizeof(struct context_manager_cap_response))) return;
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
	env->next = manager->environments;
	manager->environments = env;
	if (!reply_grant(call, grant)) {
		(void)cap_unpublish(manager->endpoint, env->info.id);
		free_environment(manager, env);
	}
	return;
failed:
	free_environment(manager, env);
	reply(call, status);
}

static void create_context(struct context_manager* manager, struct environment_record* env,
		const struct cap_request* call, const void* data) {
	struct environment_create_context_request req;
	struct context_record* ctx;
	cap_id_t grant = CAP_ID_INVALID;
	if (!require(call, CAP_ALLOCATE | CAP_DERIVE, sizeof(req), sizeof(struct context_manager_cap_response))) return;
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
	ctx->published = true;
	ctx->next = env->contexts;
	env->contexts = ctx;
	env->info.context_count++;
	if (!reply_grant(call, grant)) {
		(void)cap_unpublish(manager->endpoint, ctx->info.id);
		env->contexts = ctx->next;
		env->info.context_count--;
		free(ctx);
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
	struct context_record* ctx = find_context(env, req.id);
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
	ctx->published = true;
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

void context_manager_dispatch(struct context_manager* manager, const struct cap_request* call, const void* data) {
	struct context_manager_request_header header;
	if (manager == NULL || call == NULL) return;
	if (data == NULL || call->request_size < sizeof(header) || call->caller == PROCESS_PID_INVALID ||
			call->cap_id == CAP_ID_INVALID) {
		reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	memcpy(&header, data, sizeof(header));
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
		struct context_record* ctx = find_context(env, call->object_id);
		if (ctx == NULL || !ctx->published) continue;
		if (header.op != CONTEXT_OP_INFO) reply(call, SYSCALL_STATUS_BAD_ARGUMENT);
		else if (require(call, CAP_READ, sizeof(header), sizeof(ctx->info)))
			(void)channel_reply(call->call_id, &ctx->info, sizeof(ctx->info), SYSCALL_STATUS_OK);
		return;
	}
	reply(call, SYSCALL_STATUS_UNAVAILABLE);
}

void context_manager_handle_event(struct context_manager* manager, const struct channel_event* event) {
	if (manager == NULL || event == NULL || event->type != CHANNEL_EVENT_CAP_ZERO_GRANTS) return;
	struct environment_record* env = find_environment(manager, event->object_id);
	if (env != NULL) {
		try_collect_environment(manager, env);
		return;
	}
	for (env = manager->environments; env != NULL; env = env->next) {
		struct context_record* ctx = find_context(env, event->object_id);
		if (ctx == NULL || !ctx->published) continue;
		if (cap_unpublish_if_unused(manager->endpoint, ctx->info.id) == SYSCALL_STATUS_OK) {
			ctx->published = false;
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
	while (manager->environments != NULL) {
		struct environment_record* env = manager->environments;
		for (struct context_record* ctx = env->contexts; ctx != NULL; ctx = ctx->next)
			if (ctx->published) (void)cap_unpublish(manager->endpoint, ctx->info.id);
		(void)cap_unpublish(manager->endpoint, env->info.id);
		free_environment(manager, env);
	}
	(void)cap_unpublish(manager->endpoint, CONTEXT_MANAGER_OBJECT_ID);
	if (manager->root_domain != CAP_ID_INVALID) (void)cap_drop(manager->root_domain);
	*manager = (struct context_manager){0};
}

int context_manager_server_run(process_id_t init_pid, cap_id_t root_domain, cap_id_t ready) {
	struct context_manager manager = {0};
	channel_id_t endpoint = CHANNEL_ID_INVALID;
	cap_id_t activity = CAP_ID_INVALID;
	cap_id_t manager_cap = CAP_ID_INVALID;
	cap_id_t host_cap = CAP_ID_INVALID;
	static uint8_t buffer[CAP_MAX_REQUEST_SIZE];
	struct signal_send_response response;
	if (channel_create(&endpoint, &activity) != SYSCALL_STATUS_OK) goto failed_init;
	if (context_manager_initialize(&manager, endpoint, root_domain, init_pid, &manager_cap, &host_cap) !=
			SYSCALL_STATUS_OK)
		goto failed_init;
	if (context_manager_advertise(&manager) != SYSCALL_STATUS_OK) goto failed;
	if (signal_send(ready, manager_cap, host_cap, 0u, 0u, SIGNAL_SEND_FLAG_NONE, &response) != SYSCALL_STATUS_OK)
		goto failed;
	(void)cap_drop(ready);
	ready = CAP_ID_INVALID;
	for (;;) {
		bool received;
		do {
			struct cap_request call;
			if (channel_recv(endpoint, &call, buffer, sizeof(buffer), &received) != SYSCALL_STATUS_OK) goto failed;
			if (received) context_manager_dispatch(&manager, &call, buffer);
		} while (received);
		do {
			struct channel_event event;
			if (channel_event_recv(endpoint, &event, &received) != SYSCALL_STATUS_OK) goto failed;
			if (received) context_manager_handle_event(&manager, &event);
		} while (received);
		struct signal_message message;
		if (signal_wait(activity, &message) != SYSCALL_STATUS_OK) goto failed;
	}
failed:
	context_manager_destroy(&manager);
	root_domain = CAP_ID_INVALID;
failed_init:
	if (root_domain != CAP_ID_INVALID) (void)cap_drop(root_domain);
	if (ready != CAP_ID_INVALID) (void)cap_drop(ready);
	if (endpoint != CHANNEL_ID_INVALID) (void)channel_destroy(endpoint);
	if (activity != CAP_ID_INVALID) (void)cap_drop(activity);
	return 1;
}
