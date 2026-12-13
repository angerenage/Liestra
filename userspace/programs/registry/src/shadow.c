#include "shadow.h"

#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>

struct shadow_rule_node {
	struct registry_shadow_rule rule;
	struct shadow_rule_node* next;
};

struct shadow_policy {
	struct registry_scope_key scope;
	cap_id_t anchor;
	uint64_t guard_object;
	cap_id_t guard;
	enum registry_shadow_mode mode;
	struct shadow_rule_node* rules;
	struct shadow_policy* next;
};

struct shadow_authority {
	uint64_t object;
	struct shadow_policy* policy;
	bool bypass;
	size_t count;
	struct shadow_authority* next;
	struct registry_shadow_rule rules[];
};

static struct shadow_policy* policies;
static struct shadow_authority* authorities;
static channel_id_t shadow_endpoint;
static cap_id_t shadow_self;
static process_id_t shadow_pid;

void registry_shadow_initialize(channel_id_t endpoint, process_id_t pid, cap_id_t self) {
	shadow_endpoint = endpoint;
	shadow_self = self;
	shadow_pid = pid;
}

static bool live(cap_id_t cap) {
	bool valid = false;
	return cap_valid(cap, &valid) == SYSCALL_STATUS_OK && valid;
}

static bool policy_live(const struct shadow_policy* policy) {
	return live(policy->anchor) && live(policy->guard);
}

static bool scope_equal(const struct registry_scope_key* a, const struct registry_scope_key* b) {
	return a->scope == b->scope && a->view.environment == b->view.environment && a->view.context == b->view.context;
}

static bool scope_matches(const struct registry_scope_key* scope, const struct registry_view* view) {
	return scope->view.environment == view->environment &&
	       (scope->scope == REGISTRY_SCOPE_ENVIRONMENT || scope->view.context == view->context);
}

static struct shadow_policy* find_policy(const struct registry_scope_key* scope) {
	for (struct shadow_policy* policy = policies; policy != NULL; policy = policy->next)
		if (scope_equal(&policy->scope, scope) && policy_live(policy)) return policy;
	return NULL;
}

static struct shadow_authority* find_authority(uint64_t object) {
	for (struct shadow_authority* a = authorities; a != NULL; a = a->next)
		if (a->object == object && policy_live(a->policy)) return a;
	return NULL;
}

static bool rule_valid(const struct registry_shadow_rule* rule) {
	if (!registry_state_namespace_valid(rule->namespace_path, rule->kind == REGISTRY_SHADOW_NAMESPACE)) return false;
	switch (rule->kind) {
	case REGISTRY_SHADOW_NAMESPACE:
		return rule->protocol[0] == '\0' && rule->service[0] == '\0';
	case REGISTRY_SHADOW_PROTOCOL:
		return registry_state_name_valid(rule->protocol) && rule->service[0] == '\0';
	case REGISTRY_SHADOW_SERVICE:
		return registry_state_name_valid(rule->protocol) && registry_state_name_valid(rule->service);
	default:
		return false;
	}
}

static bool namespace_contains(const char* root, const char* path) {
	size_t size = strlen(root);
	return size == 0u || (strncmp(root, path, size) == 0 && (path[size] == '\0' || path[size] == '/'));
}

static bool rule_contains(const struct registry_shadow_rule* outer, const struct registry_shadow_rule* inner) {
	if (outer->kind == REGISTRY_SHADOW_NAMESPACE)
		return namespace_contains(outer->namespace_path, inner->namespace_path);
	if (inner->kind < outer->kind || strcmp(outer->namespace_path, inner->namespace_path) != 0 ||
			strcmp(outer->protocol, inner->protocol) != 0)
		return false;
	return outer->kind == REGISTRY_SHADOW_PROTOCOL || strcmp(outer->service, inner->service) == 0;
}

static bool rule_matches(const struct registry_shadow_rule* rule, const struct registry_service_selector* selector) {
	if (rule->kind == REGISTRY_SHADOW_NAMESPACE)
		return namespace_contains(rule->namespace_path, selector->namespace_path);
	if (strcmp(rule->namespace_path, selector->namespace_path) != 0 || strcmp(rule->protocol, selector->protocol) != 0)
		return false;
	return rule->kind == REGISTRY_SHADOW_PROTOCOL || strcmp(rule->service, selector->service) == 0;
}

static bool unrestricted(const struct shadow_authority* a) {
	if (a->count == 0u) return true;
	for (size_t i = 0u; i < a->count; i++)
		if (a->rules[i].kind == REGISTRY_SHADOW_NAMESPACE && a->rules[i].namespace_path[0] == '\0') return true;
	return false;
}

static bool authority_contains(const struct shadow_authority* a, const struct registry_shadow_rule* rule) {
	if (a->count == 0u) return true;
	for (size_t i = 0u; i < a->count; i++)
		if (rule_contains(&a->rules[i], rule)) return true;
	return false;
}

static bool authority_intersects(const struct shadow_authority* a, const struct registry_shadow_rule* rule) {
	if (a->count == 0u) return true;
	for (size_t i = 0u; i < a->count; i++)
		if (rule_contains(&a->rules[i], rule) || rule_contains(rule, &a->rules[i])) return true;
	return false;
}

bool registry_shadow_allows(
		enum registry_scope scope, const struct registry_view* view, const struct registry_service_selector* selector) {
	struct registry_scope_key key = {
		.scope = scope,
		.view = {
			.environment = view->environment,
			.context = scope == REGISTRY_SCOPE_CONTEXT ? view->context : CONTEXT_ID_INVALID
		}
	};
	const struct shadow_policy* policy = find_policy(&key);
	if (policy == NULL) return false;
	bool matches = false;
	for (const struct shadow_rule_node* node = policy->rules; node != NULL; node = node->next) {
		if (rule_matches(&node->rule, selector)) {
			matches = true;
			break;
		}
	}
	return policy->mode == REGISTRY_SHADOW_WHITELIST ? matches : !matches;
}

bool registry_shadow_is_authority(uint64_t object) {
	const struct shadow_authority* a = find_authority(object);
	return a != NULL && !a->bypass;
}

bool registry_shadow_is_bypass(uint64_t object) {
	const struct shadow_authority* a = find_authority(object);
	return a != NULL && a->bypass;
}

bool registry_shadow_bind_view(const struct cap_request* request, struct registry_view* view) {
	if (request->object_id == REGISTRY_SERVICE_OBJECT_ID) return true;
	const struct shadow_authority* a = find_authority(request->object_id);
	if (a == NULL || !a->bypass || !scope_matches(&a->policy->scope, view)) return false;
	view->bypass = a->object;
	view->bypass_cap = request->cap_id;
	return true;
}

bool registry_shadow_view_valid(const struct registry_view* view) {
	if (view->bypass == 0u) return true;
	const struct shadow_authority* a = find_authority(view->bypass);
	return a != NULL && a->bypass && scope_matches(&a->policy->scope, view);
}

bool registry_shadow_scope_visible(const struct registry_view* view, const struct registry_scope_key* scope,
		const struct registry_service_selector* selector) {
	if (view->bypass == 0u) return true;
	const struct shadow_authority* a = find_authority(view->bypass);
	if (a == NULL || !a->bypass || !scope_matches(&a->policy->scope, view) || scope->scope >= a->policy->scope.scope)
		return false;
	for (size_t i = 0u; i < a->count; i++)
		if (rule_matches(&a->rules[i], selector)) return true;
	return false;
}

static void clear_rules(struct shadow_policy* policy) {
	while (policy->rules != NULL) {
		struct shadow_rule_node* node = policy->rules;
		policy->rules = node->next;
		free(node);
	}
}

static void remove_authority(struct shadow_authority** cursor) {
	struct shadow_authority* a = *cursor;
	*cursor = a->next;
	(void)cap_unpublish(shadow_endpoint, a->object);
	free(a);
}

void registry_shadow_prune(void) {
	struct shadow_policy** cursor = &policies;
	while (*cursor != NULL) {
		struct shadow_policy* policy = *cursor;
		if (policy_live(policy)) {
			cursor = &policy->next;
			continue;
		}
		*cursor = policy->next;
		struct shadow_authority** a = &authorities;
		while (*a != NULL) {
			if ((*a)->policy == policy) remove_authority(a);
			else a = &(*a)->next;
		}
		clear_rules(policy);
		(void)cap_unpublish(shadow_endpoint, policy->guard_object);
		(void)cap_drop(policy->anchor);
		registry_state_shadow_changed(&policy->scope);
		free(policy);
	}
}

bool registry_shadow_handle_event(const struct channel_event* event) {
	if (event->type != CHANNEL_EVENT_CAP_ZERO_GRANTS || event->reserved != 0u) return false;
	/* The guard generates a local event even if all administration handles
	 * have already been dropped. */
	registry_shadow_prune();
	struct shadow_authority** cursor = &authorities;
	while (*cursor != NULL && (*cursor)->object != event->object_id) cursor = &(*cursor)->next;
	if (*cursor == NULL) return false;
	if (cap_unpublish_if_unused(shadow_endpoint, event->object_id) == SYSCALL_STATUS_OK) {
		struct shadow_authority* a = *cursor;
		*cursor = a->next;
		if (a->bypass) registry_state_shadow_changed(&a->policy->scope);
		free(a);
	}
	return true;
}

static bool reply(const struct cap_request* call, const void* data, size_t size) {
	return channel_reply(call->call_id, data, size, SYSCALL_STATUS_OK) == SYSCALL_STATUS_OK;
}

static bool status_reply(const struct cap_request* call, enum registry_status status) {
	const struct registry_response response = {.status = status};
	return reply(call, &response, sizeof(response));
}

static bool bad_request(const struct cap_request* call) {
	return channel_reply(call->call_id, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT) == SYSCALL_STATUS_OK;
}

static bool has_rights(const struct cap_request* call, cap_rights_t rights) {
	return (call->rights & (CAP_CALL | rights)) == (CAP_CALL | rights);
}

static enum registry_status prepare_authority(struct shadow_policy* policy, bool bypass,
		const struct registry_shadow_rule* rules, size_t count, process_id_t target, cap_rights_t rights,
		cap_id_t parent, struct shadow_authority** out, cap_id_t* grant) {
	struct shadow_authority* a = calloc(1u, sizeof(*a) + count * sizeof(*rules));
	if (a == NULL) return REGISTRY_STATUS_NO_MEMORY;
	a->policy = policy;
	a->bypass = bypass;
	a->count = count;
	if (count != 0u) memcpy(a->rules, rules, count * sizeof(*rules));
	a->object = registry_state_allocate_object_id();
	if (a->object == 0u ||
			cap_publish(shadow_endpoint, a->object, target, rights, parent, grant) != SYSCALL_STATUS_OK) {
		free(a);
		return REGISTRY_STATUS_RESOURCE_FAILURE;
	}
	*out = a;
	return REGISTRY_STATUS_OK;
}

static void finish_authority(struct shadow_authority* a, bool commit) {
	if (a == NULL) return;
	if (!commit) {
		(void)cap_unpublish(shadow_endpoint, a->object);
		free(a);
		return;
	}
	a->next = authorities;
	authorities = a;
}

static bool create_shadow(const struct cap_request* call, const struct registry_create_shadow_request* req) {
	struct registry_shadow_cap_response response = {.status = REGISTRY_STATUS_DENIED};
	struct shadow_policy* policy = NULL;
	struct shadow_authority* a = NULL;
	bool valid = false;
	if (call->request_size != sizeof(*req) || call->response_capacity < sizeof(response)) return bad_request(call);
	if (!has_rights(call, CAP_ALLOCATE) || call->object_id != REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID)
		return reply(call, &response, sizeof(response));
	if (req->environment == ENVIRONMENT_ID_INVALID || req->target == PROCESS_PID_INVALID ||
			(req->scope != REGISTRY_SCOPE_ENVIRONMENT && req->scope != REGISTRY_SCOPE_CONTEXT) ||
			((req->scope == REGISTRY_SCOPE_CONTEXT) != (req->context != CONTEXT_ID_INVALID))) {
		response.status = REGISTRY_STATUS_INVALID_ARGUMENT;
		return reply(call, &response, sizeof(response));
	}
	/* The allocator holder is trusted to supply scope IDs. Never call back into
	 * the Context Manager from this operation. */
	if (process_validate_delegated_capability(
				shadow_self, req->anchor, REGISTRY_SHADOW_ANCHOR_RIGHTS, call->caller, CAP_ID_INVALID, &valid) !=
					SYSCALL_STATUS_OK ||
			!valid)
		return reply(call, &response, sizeof(response));
	const struct registry_scope_key scope = {
		.scope = req->scope, .view = {.environment = req->environment, .context = req->context}
	};
	if (find_policy(&scope) != NULL) response.status = REGISTRY_STATUS_CONFLICT;
	else if ((policy = calloc(1u, sizeof(*policy))) == NULL) response.status = REGISTRY_STATUS_NO_MEMORY;
	else {
		policy->scope = scope;
		policy->anchor = req->anchor;
		policy->mode = REGISTRY_SHADOW_WHITELIST;
		policy->guard_object = registry_state_allocate_object_id();
		if (policy->guard_object == 0u ||
				cap_publish(shadow_endpoint, policy->guard_object, shadow_pid, CAP_READ, req->anchor, &policy->guard) !=
						SYSCALL_STATUS_OK)
			response.status = REGISTRY_STATUS_RESOURCE_FAILURE;
		else
			response.status = prepare_authority(policy,
					false,
					NULL,
					0u,
					req->target,
					REGISTRY_SHADOW_FULL_RIGHTS,
					req->anchor,
					&a,
					&response.capability);
	}
	bool replied = reply(call, &response, sizeof(response));
	bool commit = replied && response.status == REGISTRY_STATUS_OK;
	finish_authority(a, commit);
	if (commit) {
		policy->next = policies;
		policies = policy;
	}
	else {
		if (policy != NULL && policy->guard != CAP_ID_INVALID)
			(void)cap_unpublish(shadow_endpoint, policy->guard_object);
		free(policy);
		(void)cap_drop(req->anchor);
	}
	return replied;
}

static bool derive(const struct cap_request* call, struct shadow_authority* a,
		const struct registry_shadow_derive_request* req, bool bypass) {
	struct registry_shadow_cap_response response = {.status = REGISTRY_STATUS_DENIED};
	struct shadow_authority* child = NULL;
	if (call->request_size < sizeof(*req) || call->response_capacity < sizeof(response) || req->count == 0u ||
			req->count > (call->request_size - sizeof(*req)) / sizeof(*req->rules) ||
			call->request_size != sizeof(*req) + req->count * sizeof(*req->rules))
		return bad_request(call);
	if (!has_rights(call, CAP_DERIVE | (bypass ? CAP_MANAGE : 0u))) return reply(call, &response, sizeof(response));
	cap_rights_t allowed = bypass ? REGISTRY_BYPASS_FULL_RIGHTS : REGISTRY_SHADOW_FULL_RIGHTS;
	if ((req->rights & CAP_CALL) == 0u || (req->rights & ~(allowed & call->rights)) != 0u) {
		response.status = REGISTRY_STATUS_INVALID_ARGUMENT;
		return reply(call, &response, sizeof(response));
	}
	for (size_t i = 0u; i < req->count; i++) {
		if (!rule_valid(&req->rules[i])) {
			response.status = REGISTRY_STATUS_INVALID_ARGUMENT;
			return reply(call, &response, sizeof(response));
		}
		if (!authority_contains(a, &req->rules[i])) return reply(call, &response, sizeof(response));
	}
	response.status = prepare_authority(a->policy,
			bypass,
			req->rules,
			(size_t)req->count,
			call->caller,
			req->rights,
			call->cap_id,
			&child,
			&response.capability);
	bool replied = reply(call, &response, sizeof(response));
	finish_authority(child, replied && response.status == REGISTRY_STATUS_OK);
	return replied;
}

static bool list_rules(const struct cap_request* call, const struct shadow_authority* a,
		const struct registry_shadow_list_request* req) {
	struct registry_shadow_list_response failure = {.status = REGISTRY_STATUS_DENIED};
	if (call->request_size != sizeof(*req) || call->response_capacity < sizeof(failure) ||
			req->size > (call->response_capacity - sizeof(failure)) / sizeof(struct registry_shadow_rule))
		return bad_request(call);
	if (!has_rights(call, CAP_READ)) return reply(call, &failure, sizeof(failure));
	struct registry_shadow_list_response* response =
			calloc(1u, sizeof(*response) + req->size * sizeof(*response->rules));
	if (response == NULL) {
		failure.status = REGISTRY_STATUS_NO_MEMORY;
		return reply(call, &failure, sizeof(failure));
	}
	for (const struct shadow_rule_node* node = a->policy->rules; node != NULL; node = node->next) {
		if (!authority_intersects(a, &node->rule)) continue;
		if (response->total++ < req->offset || response->returned == req->size) continue;
		response->rules[response->returned++] = node->rule;
	}
	bool replied = reply(call, response, sizeof(*response) + response->returned * sizeof(*response->rules));
	free(response);
	return replied;
}

static bool modify_rule(const struct cap_request* call, struct shadow_authority* a,
		const struct registry_shadow_rule_request* req, bool add) {
	if (call->request_size != sizeof(*req) || call->response_capacity < sizeof(struct registry_response))
		return bad_request(call);
	if (!has_rights(call, CAP_WRITE)) return status_reply(call, REGISTRY_STATUS_DENIED);
	if (!rule_valid(&req->rule)) return status_reply(call, REGISTRY_STATUS_INVALID_ARGUMENT);
	if (!authority_contains(a, &req->rule)) return status_reply(call, REGISTRY_STATUS_DENIED);
	struct shadow_rule_node** cursor = &a->policy->rules;
	while (*cursor != NULL &&
			!(rule_contains(&(*cursor)->rule, &req->rule) && rule_contains(&req->rule, &(*cursor)->rule)))
		cursor = &(*cursor)->next;
	if (add && *cursor != NULL) return status_reply(call, REGISTRY_STATUS_OK);
	if (!add && *cursor == NULL) return status_reply(call, REGISTRY_STATUS_NOT_FOUND);
	struct shadow_rule_node* node = add ? malloc(sizeof(*node)) : *cursor;
	if (node == NULL) return status_reply(call, REGISTRY_STATUS_NO_MEMORY);
	if (!status_reply(call, REGISTRY_STATUS_OK)) {
		if (add) free(node);
		return false;
	}
	if (add) {
		*node = (struct shadow_rule_node){.rule = req->rule};
		*cursor = node;
	}
	else {
		*cursor = node->next;
		free(node);
	}
	registry_state_shadow_changed(&a->policy->scope);
	return true;
}

bool registry_shadow_dispatch(const struct cap_request* call, const void* data) {
	const struct registry_request_header* header = data;
	if (header->op == REGISTRY_OP_CREATE_SHADOW) return create_shadow(call, data);
	struct shadow_authority* a = find_authority(call->object_id);
	if (a == NULL || a->bypass) return bad_request(call);
	switch (header->op) {
	case REGISTRY_SHADOW_OP_INFO: {
		struct registry_shadow_info_response response = {.status = REGISTRY_STATUS_DENIED};
		if (call->request_size != sizeof(*header) || call->response_capacity < sizeof(response))
			return bad_request(call);
		if (has_rights(call, CAP_READ)) {
			response.status = REGISTRY_STATUS_OK;
			response.info = (struct registry_shadow_info){
				.scope = a->policy->scope.scope,
				.environment = a->policy->scope.view.environment,
				.context = a->policy->scope.view.context,
				.mode = a->policy->mode,
				.unrestricted = unrestricted(a)
			};
		}
		return reply(call, &response, sizeof(response));
	}
	case REGISTRY_SHADOW_OP_LIST_RULES:
		return list_rules(call, a, data);
	case REGISTRY_SHADOW_OP_ADD_RULE:
		return modify_rule(call, a, data, true);
	case REGISTRY_SHADOW_OP_REMOVE_RULE:
		return modify_rule(call, a, data, false);
	case REGISTRY_SHADOW_OP_CLEAR_RULES:
		if (call->request_size != sizeof(*header) || call->response_capacity < sizeof(struct registry_response))
			return bad_request(call);
		if (!has_rights(call, CAP_WRITE) || !unrestricted(a)) return status_reply(call, REGISTRY_STATUS_DENIED);
		if (!status_reply(call, REGISTRY_STATUS_OK)) return false;
		clear_rules(a->policy);
		registry_state_shadow_changed(&a->policy->scope);
		return true;
	case REGISTRY_SHADOW_OP_SET_MODE: {
		const struct registry_shadow_mode_request* req = data;
		if (call->request_size != sizeof(*req) || call->response_capacity < sizeof(struct registry_response))
			return bad_request(call);
		if (!has_rights(call, CAP_MANAGE) || !unrestricted(a)) return status_reply(call, REGISTRY_STATUS_DENIED);
		if (req->mode != REGISTRY_SHADOW_WHITELIST && req->mode != REGISTRY_SHADOW_BLACKLIST)
			return status_reply(call, REGISTRY_STATUS_INVALID_ARGUMENT);
		if (!status_reply(call, REGISTRY_STATUS_OK)) return false;
		if (a->policy->mode != req->mode) {
			a->policy->mode = req->mode;
			registry_state_shadow_changed(&a->policy->scope);
		}
		return true;
	}
	case REGISTRY_SHADOW_OP_DERIVE:
		return derive(call, a, data, false);
	case REGISTRY_SHADOW_OP_CREATE_BYPASS:
		return derive(call, a, data, true);
	default:
		return bad_request(call);
	}
}
