#include "registry.h"

#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/process.h>
#include <system/signal.h>

#include "shadow.h"

struct registry_advertisement {
	struct registry_service_selector selector;
	uint32_t minor;
	process_id_t owner;
	cap_id_t capability;
	uint64_t liveness_object_id;
	uint64_t authority_object_id;
	cap_id_t authority_guard;
	cap_id_t publication;
	struct registry_scope_key scope;
	cap_rights_t registry_rights;
	cap_rights_t client_rights;
	struct registry_advertisement* next;
};

struct registry_state_watch {
	uint64_t id;
	process_id_t owner;
	struct registry_protocol_query query;
	struct registry_view view;
	cap_id_t context_capability;
	cap_id_t signal_capability;
	cap_id_t bypass_guard;
	uint64_t liveness_object_id;
	uint64_t counter;
	struct registry_state_watch* next;
};

struct registry_advertise_transaction {
	struct registry_advertisement** cursor;
	struct registry_advertisement* current;
	struct registry_advertisement* replacement;
};

struct registry_withdraw_transaction {
	struct registry_advertisement** cursor;
	struct registry_advertisement* removed;
};

struct registry_unwatch_transaction {
	struct registry_state_watch** cursor;
	struct registry_state_watch* removed;
};

static struct registry_advertisement* advertisements;
static struct registry_state_watch* watches;
static uint64_t next_watch_id = 1u;
static uint64_t next_object_id = REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID + 1u;
static channel_id_t registry_endpoint = CHANNEL_ID_INVALID;
static cap_id_t registry_self = CAP_ID_INVALID;

bool registry_state_initialize(channel_id_t endpoint, cap_id_t self) {
	if (endpoint == CHANNEL_ID_INVALID || registry_endpoint != CHANNEL_ID_INVALID || self == CAP_ID_INVALID)
		return false;
	registry_endpoint = endpoint;
	registry_self = self;
	return true;
}

bool registry_publication_allows_global(uint64_t object_id, cap_rights_t rights) {
	return object_id == REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID &&
	       (rights & REGISTRY_PUBLICATION_RIGHTS) == REGISTRY_PUBLICATION_RIGHTS;
}

uint64_t registry_state_allocate_object_id(void) {
	if (next_object_id == 0u || next_object_id == UINT64_MAX) return 0u;
	return next_object_id++;
}

static bool publish_liveness_object(process_id_t owner, uint64_t* out_object_id) {
	if (owner == PROCESS_PID_INVALID || out_object_id == NULL) return false;
	uint64_t object_id = registry_state_allocate_object_id();
	if (object_id == 0u ||
			cap_publish(registry_endpoint, object_id, owner, CAP_READ, CAP_ID_INVALID, NULL) != SYSCALL_STATUS_OK)
		return false;
	*out_object_id = object_id;
	return true;
}

/* Owner liveness and publication authority liveness are independent. The registry
 * holds this guard so lookup can reject a revoked publication before processing its event. */
static bool publish_authority_guard(
		process_id_t registry_pid, cap_id_t publication, uint64_t* out_object_id, cap_id_t* out_guard) {
	uint64_t object_id = registry_state_allocate_object_id();
	if (object_id == 0u || cap_publish(registry_endpoint, object_id, registry_pid, CAP_READ, publication, out_guard) !=
								   SYSCALL_STATUS_OK)
		return false;
	*out_object_id = object_id;
	return true;
}

static bool bounded_terminated(const char* value, size_t capacity, size_t* out_length) {
	if (value == NULL) return false;
	for (size_t i = 0u; i < capacity; i++) {
		if (value[i] != '\0') continue;
		if (out_length != NULL) *out_length = i;
		return true;
	}
	return false;
}

static bool name_character_valid(char value) {
	return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || (value >= '0' && value <= '9') ||
	       value == '_' || value == '-' || value == '.';
}

static bool string_has_prefix(const char* value, const char* prefix, size_t prefix_length) {
	for (size_t i = 0u; i < prefix_length; i++) {
		if (value[i] != prefix[i]) return false;
	}
	return true;
}

bool registry_state_name_valid(const char* name) {
	size_t length;

	if (!bounded_terminated(name, REGISTRY_NAME_MAX + 1u, &length) || length == 0u) return false;
	if ((length == 1u && name[0] == '.') || (length == 2u && name[0] == '.' && name[1] == '.')) return false;
	for (size_t i = 0u; i < length; i++) {
		if (!name_character_valid(name[i])) return false;
	}
	return true;
}

bool registry_state_namespace_valid(const char* namespace_path, bool allow_root) {
	size_t length;
	size_t component_start = 0u;

	if (!bounded_terminated(namespace_path, REGISTRY_NAMESPACE_PATH_MAX + 1u, &length)) return false;
	if (length == 0u) return allow_root;
	for (size_t i = 0u; i <= length; i++) {
		if (i != length && namespace_path[i] != '/') {
			if (!name_character_valid(namespace_path[i])) return false;
			continue;
		}
		size_t component_length = i - component_start;
		if (component_length == 0u || component_length > REGISTRY_NAME_MAX) return false;
		if ((component_length == 1u && namespace_path[component_start] == '.') ||
				(component_length == 2u && namespace_path[component_start] == '.' &&
						namespace_path[component_start + 1u] == '.'))
			return false;
		component_start = i + 1u;
	}
	return true;
}

bool registry_state_query_valid(const struct registry_protocol_query* query) {
	return query != NULL && registry_state_namespace_valid(query->namespace_path, false) &&
	       registry_state_name_valid(query->protocol);
}

bool registry_state_selector_valid(const struct registry_service_selector* selector) {
	return selector != NULL && registry_state_namespace_valid(selector->namespace_path, false) &&
	       registry_state_name_valid(selector->protocol) && registry_state_name_valid(selector->service);
}

static int selector_compare(
		const struct registry_service_selector* left, const struct registry_service_selector* right) {
	int comparison = strcmp(left->namespace_path, right->namespace_path);
	if (comparison != 0) return comparison;
	comparison = strcmp(left->protocol, right->protocol);
	if (comparison != 0) return comparison;
	if (left->major < right->major) return -1;
	if (left->major > right->major) return 1;
	return strcmp(left->service, right->service);
}

static bool query_matches_protocol(
		const struct registry_protocol_query* query, const struct registry_advertisement* ad) {
	return strcmp(query->namespace_path, ad->selector.namespace_path) == 0 &&
	       strcmp(query->protocol, ad->selector.protocol) == 0 && query->major == ad->selector.major;
}

static bool query_matches(const struct registry_protocol_query* query, const struct registry_advertisement* ad) {
	return query_matches_protocol(query, ad) && ad->minor >= query->minor;
}

static int scope_compare(const struct registry_scope_key* left, const struct registry_scope_key* right) {
	if (left->scope != right->scope) return left->scope < right->scope ? -1 : 1;
	if (left->view.environment != right->view.environment)
		return left->view.environment < right->view.environment ? -1 : 1;
	if (left->view.context != right->view.context) return left->view.context < right->view.context ? -1 : 1;
	return 0;
}

static int advertisement_compare(const struct registry_advertisement* ad,
		const struct registry_service_selector* selector, const struct registry_scope_key* scope) {
	int comparison = selector_compare(&ad->selector, selector);
	return comparison != 0 ? comparison : scope_compare(&ad->scope, scope);
}

static bool scope_visible(const struct registry_scope_key* scope, const struct registry_view* view) {
	switch (scope->scope) {
	case REGISTRY_SCOPE_GLOBAL:
		return true;
	case REGISTRY_SCOPE_ENVIRONMENT:
		return scope->view.environment == view->environment;
	case REGISTRY_SCOPE_CONTEXT:
		return scope->view.environment == view->environment && scope->view.context == view->context;
	default:
		return false;
	}
}

static bool same_identity(const struct registry_service_selector* a, const struct registry_service_selector* b) {
	return strcmp(a->namespace_path, b->namespace_path) == 0 && strcmp(a->protocol, b->protocol) == 0 &&
	       strcmp(a->service, b->service) == 0;
}

static bool candidate_visible(const struct registry_advertisement* ad, const struct registry_view* view) {
	return scope_visible(&ad->scope, view) && registry_shadow_scope_visible(view, &ad->scope, &ad->selector);
}

/* Resolve the versionless identity first. A local major revision masks all
 * broader revisions, even if the requested major or minor is not provided. */
static int winning_scope(const struct registry_service_selector* selector, const struct registry_view* view,
		const struct registry_advertisement* extra, const struct registry_advertisement* omit) {
	bool present[3] = {false};
	for (const struct registry_advertisement* ad = advertisements; ad != NULL; ad = ad->next) {
		if (ad != omit && same_identity(selector, &ad->selector) && candidate_visible(ad, view))
			present[ad->scope.scope] = true;
	}
	if (extra != NULL && same_identity(selector, &extra->selector) && candidate_visible(extra, view))
		present[extra->scope.scope] = true;
	int winner = present[REGISTRY_SCOPE_GLOBAL] ? REGISTRY_SCOPE_GLOBAL : -1;
	bool environment_allows = registry_shadow_allows(REGISTRY_SCOPE_ENVIRONMENT, view, selector);
	if (present[REGISTRY_SCOPE_ENVIRONMENT] && (winner < 0 || environment_allows)) winner = REGISTRY_SCOPE_ENVIRONMENT;
	/* An environment's policy also bounds substitutions of Global services
	 * by its contexts. Contexts may independently shadow Environment services. */
	if (present[REGISTRY_SCOPE_CONTEXT] &&
			(winner < 0 || (registry_shadow_allows(REGISTRY_SCOPE_CONTEXT, view, selector) &&
								   (!present[REGISTRY_SCOPE_GLOBAL] || environment_allows))))
		winner = REGISTRY_SCOPE_CONTEXT;
	return winner;
}

static bool advertisement_visible(const struct registry_advertisement* ad, const struct registry_view* view) {
	return candidate_visible(ad, view) && winning_scope(&ad->selector, view, NULL, NULL) == (int)ad->scope.scope;
}

static bool advertisement_same(const struct registry_advertisement* ad, uint32_t minor, cap_id_t capability,
		cap_rights_t registry_rights, cap_rights_t rights, cap_id_t publication) {
	return ad->minor == minor && ad->capability == capability && ad->client_rights == rights &&
	       ad->registry_rights == registry_rights && ad->publication == publication;
}

static void remove_watch(struct registry_state_watch** cursor) {
	struct registry_state_watch* removed = *cursor;

	*cursor = removed->next;
	(void)cap_unpublish(registry_endpoint, removed->liveness_object_id);
	(void)cap_drop(removed->signal_capability);
	(void)cap_drop(removed->context_capability);
	if (removed->bypass_guard != CAP_ID_INVALID) (void)cap_drop(removed->bypass_guard);
	free(removed);
}

static void notify_watches(const struct registry_advertisement* old_ad, const struct registry_advertisement* new_ad,
		const struct registry_scope_key* policy_scope) {
	struct registry_state_watch** cursor = &watches;

	while (*cursor != NULL) {
		struct registry_state_watch* watch = *cursor;
		bool valid = false;
		bool matches = policy_scope != NULL && scope_visible(policy_scope, &watch->view);
		const struct registry_advertisement* changed = new_ad != NULL ? new_ad : old_ad;
		if (changed != NULL && strcmp(watch->query.namespace_path, changed->selector.namespace_path) == 0 &&
				strcmp(watch->query.protocol, changed->selector.protocol) == 0) {
			int before = winning_scope(&changed->selector, &watch->view, old_ad, new_ad);
			int after = winning_scope(&changed->selector, &watch->view, NULL, NULL);
			matches = before != after ||
			          (old_ad != NULL && candidate_visible(old_ad, &watch->view) &&
							  before == (int)old_ad->scope.scope && query_matches_protocol(&watch->query, old_ad)) ||
			          (new_ad != NULL && candidate_visible(new_ad, &watch->view) && after == (int)new_ad->scope.scope &&
							  query_matches_protocol(&watch->query, new_ad));
		}

		if (!registry_shadow_view_valid(&watch->view) ||
				(watch->bypass_guard != CAP_ID_INVALID &&
						(process_validate_capability(registry_self, watch->bypass_guard, CAP_CALL, &valid) !=
										SYSCALL_STATUS_OK ||
								!valid)) ||
				process_validate_capability(
						registry_self, watch->context_capability, REGISTRY_CONTEXT_PROOF_RIGHTS, &valid) !=
						SYSCALL_STATUS_OK ||
				!valid || cap_valid(watch->signal_capability, &valid) != SYSCALL_STATUS_OK || !valid) {
			remove_watch(cursor);
			continue;
		}
		if (matches) {
			struct signal_send_response response;
			uint64_t counter = watch->counter + 1u;
			if (counter == 0u) counter = 1u;
			if (signal_send(watch->signal_capability, counter, 0u, 0u, 0u, SIGNAL_SEND_FLAG_COALESCE, &response) !=
					SYSCALL_STATUS_OK) {
				remove_watch(cursor);
				continue;
			}
			watch->counter = counter;
		}
		cursor = &watch->next;
	}
}

void registry_state_shadow_changed(const struct registry_scope_key* scope) {
	notify_watches(NULL, NULL, scope);
}

static void prune_dead_advertisements(void) {
	struct registry_advertisement** cursor = &advertisements;

	while (*cursor != NULL) {
		struct registry_advertisement* ad = *cursor;
		bool valid = false;
		if (cap_valid(ad->capability, &valid) == SYSCALL_STATUS_OK && valid &&
				cap_valid(ad->authority_guard, &valid) == SYSCALL_STATUS_OK && valid) {
			cursor = &ad->next;
			continue;
		}
		*cursor = ad->next;
		(void)cap_unpublish(registry_endpoint, ad->liveness_object_id);
		(void)cap_unpublish(registry_endpoint, ad->authority_object_id);
		(void)cap_drop(ad->capability);
		notify_watches(ad, NULL, NULL);
		free(ad);
	}
}

enum registry_status registry_state_advertise_prepare(process_id_t registry_pid, process_id_t owner,
		cap_id_t publication, const struct registry_scope_key* scope, const struct registry_service_selector* selector,
		uint32_t minor, cap_id_t factory, cap_rights_t registry_rights, cap_rights_t client_rights,
		struct registry_advertise_transaction** out_transaction) {
	struct registry_advertisement** cursor;
	struct registry_advertise_transaction* transaction;
	struct registry_advertisement* replacement;
	bool valid = false;

	if (registry_pid == PROCESS_PID_INVALID || owner == PROCESS_PID_INVALID || publication == CAP_ID_INVALID ||
			scope == NULL || !registry_state_selector_valid(selector) || factory == CAP_ID_INVALID ||
			client_rights == 0u ||
			(registry_rights & (client_rights | CAP_DELEGATE)) != (client_rights | CAP_DELEGATE) ||
			out_transaction == NULL)
		return REGISTRY_STATUS_INVALID_ARGUMENT;
	*out_transaction = NULL;
	syscall_status_t status = process_validate_delegated_capability(
			registry_self, factory, REGISTRY_FACTORY_RIGHTS, owner, CAP_ID_INVALID, &valid);
	if (status != SYSCALL_STATUS_OK) return REGISTRY_STATUS_RESOURCE_FAILURE;
	if (!valid) return REGISTRY_STATUS_DENIED;
	prune_dead_advertisements();
	const struct registry_advertisement candidate = {.selector = *selector, .scope = *scope};
	if (winning_scope(selector, &scope->view, &candidate, NULL) != (int)scope->scope) return REGISTRY_STATUS_CONFLICT;
	cursor = &advertisements;
	while (*cursor != NULL && advertisement_compare(*cursor, selector, scope) < 0) cursor = &(*cursor)->next;
	struct registry_advertisement* current = NULL;
	if (*cursor != NULL && advertisement_compare(*cursor, selector, scope) == 0) {
		current = *cursor;
		if (current->owner != owner) return REGISTRY_STATUS_CONFLICT;
		if (advertisement_same(current, minor, factory, registry_rights, client_rights, publication))
			return REGISTRY_STATUS_OK;
	}
	transaction = malloc(sizeof(*transaction));
	if (transaction == NULL) return REGISTRY_STATUS_NO_MEMORY;
	replacement = calloc(1u, sizeof(*replacement));
	if (replacement == NULL) {
		free(transaction);
		return REGISTRY_STATUS_NO_MEMORY;
	}
	if (current != NULL) replacement->liveness_object_id = current->liveness_object_id;
	else if (!publish_liveness_object(owner, &replacement->liveness_object_id)) goto failed;
	if (!publish_authority_guard(
				registry_pid, publication, &replacement->authority_object_id, &replacement->authority_guard))
		goto failed;
	replacement->selector = *selector;
	replacement->minor = minor;
	replacement->owner = owner;
	replacement->capability = factory;
	replacement->publication = publication;
	replacement->scope = *scope;
	replacement->registry_rights = registry_rights;
	replacement->client_rights = client_rights;
	replacement->next = current != NULL ? current->next : *cursor;
	*transaction = (struct registry_advertise_transaction){
		.cursor = cursor,
		.current = current,
		.replacement = replacement,
	};
	*out_transaction = transaction;
	return REGISTRY_STATUS_OK;
failed:
	if (current == NULL && replacement->liveness_object_id != 0u)
		(void)cap_unpublish(registry_endpoint, replacement->liveness_object_id);
	free(replacement);
	free(transaction);
	return REGISTRY_STATUS_RESOURCE_FAILURE;
}

void registry_state_advertise_finish(struct registry_advertise_transaction* transaction, bool commit) {
	struct registry_advertisement* current;
	struct registry_advertisement* replacement;

	if (transaction == NULL) return;
	current = transaction->current;
	replacement = transaction->replacement;
	if (!commit) {
		if (current == NULL) (void)cap_unpublish(registry_endpoint, replacement->liveness_object_id);
		(void)cap_unpublish(registry_endpoint, replacement->authority_object_id);
		free(replacement);
		free(transaction);
		return;
	}
	if (current != NULL) {
		if (current->capability != replacement->capability) (void)cap_drop(current->capability);
		(void)cap_unpublish(registry_endpoint, current->authority_object_id);
	}
	*transaction->cursor = replacement;
	notify_watches(current, replacement, NULL);
	free(current);
	free(transaction);
}

enum registry_status registry_state_withdraw_prepare(process_id_t owner, const struct registry_scope_key* scope,
		const struct registry_service_selector* selector, struct registry_withdraw_transaction** out_transaction) {
	struct registry_advertisement** cursor;
	struct registry_withdraw_transaction* transaction;

	if (owner == PROCESS_PID_INVALID || scope == NULL || !registry_state_selector_valid(selector) ||
			out_transaction == NULL)
		return REGISTRY_STATUS_INVALID_ARGUMENT;
	*out_transaction = NULL;
	prune_dead_advertisements();
	cursor = &advertisements;
	while (*cursor != NULL && advertisement_compare(*cursor, selector, scope) < 0) cursor = &(*cursor)->next;
	if (*cursor == NULL || advertisement_compare(*cursor, selector, scope) != 0) return REGISTRY_STATUS_NOT_FOUND;
	if ((*cursor)->owner != owner) return REGISTRY_STATUS_DENIED;
	transaction = malloc(sizeof(*transaction));
	if (transaction == NULL) return REGISTRY_STATUS_NO_MEMORY;
	*transaction = (struct registry_withdraw_transaction){.cursor = cursor, .removed = *cursor};
	*out_transaction = transaction;
	return REGISTRY_STATUS_OK;
}

void registry_state_withdraw_finish(struct registry_withdraw_transaction* transaction, bool commit) {
	struct registry_advertisement* removed;

	if (transaction == NULL) return;
	removed = transaction->removed;
	if (commit) {
		(void)cap_drop(removed->capability);
		*transaction->cursor = removed->next;
		(void)cap_unpublish(registry_endpoint, removed->liveness_object_id);
		(void)cap_unpublish(registry_endpoint, removed->authority_object_id);
		notify_watches(removed, NULL, NULL);
		free(removed);
	}
	free(transaction);
}

static void fill_service_info(const struct registry_advertisement* ad, struct registry_service_info* info) {
	*info = (struct registry_service_info){
		.selector = ad->selector,
		.minor = ad->minor,
		.rights = ad->client_rights,
	};
}

enum registry_status registry_state_select(process_id_t registry_pid, const struct registry_view* view,
		const struct registry_protocol_query* query, const char* service, struct registry_factory_job* job) {
	if (job == NULL || view == NULL || registry_pid == PROCESS_PID_INVALID || job->target == PROCESS_PID_INVALID ||
			!registry_state_query_valid(query) || !registry_state_name_valid(service) ||
			(job->privileged && job->rights == 0u))
		return REGISTRY_STATUS_INVALID_ARGUMENT;
	prune_dead_advertisements();
	for (const struct registry_advertisement* ad = advertisements; ad != NULL; ad = ad->next) {
		if (!query_matches_protocol(query, ad) || strcmp(service, ad->selector.service) != 0 ||
				!advertisement_visible(ad, view))
			continue;
		if (!query_matches(query, ad)) return REGISTRY_STATUS_NOT_FOUND;
		cap_rights_t rights = job->privileged ? job->rights : ad->client_rights;
		if ((ad->registry_rights & (rights | CAP_DELEGATE)) != (rights | CAP_DELEGATE)) return REGISTRY_STATUS_DENIED;
		if (cap_delegate(ad->capability, registry_pid, CAP_CALL, &job->factory) != SYSCALL_STATUS_OK)
			return REGISTRY_STATUS_RESOURCE_FAILURE;
		/* Like a watch, an asynchronous acquisition retains a same-object child
		 * of the exact bypass grant, not merely the policy or routing object. */
		job->bypass_guard = CAP_ID_INVALID;
		if (view->bypass != 0u &&
				cap_delegate(view->bypass_cap, registry_pid, CAP_CALL, &job->bypass_guard) != SYSCALL_STATUS_OK) {
			(void)cap_drop(job->factory);
			job->factory = CAP_ID_INVALID;
			return REGISTRY_STATUS_DENIED;
		}
		job->rights = rights;
		job->owner = ad->owner;
		job->advertised_factory = ad->capability;
		job->authority_guard = ad->authority_guard;
		fill_service_info(ad, &job->info);
		return REGISTRY_STATUS_OK;
	}
	return REGISTRY_STATUS_NOT_FOUND;
}

bool registry_state_contains(const struct registry_service_selector* selector) {
	if (!registry_state_selector_valid(selector)) return false;
	prune_dead_advertisements();
	for (const struct registry_advertisement* ad = advertisements; ad != NULL; ad = ad->next) {
		if (selector_compare(&ad->selector, selector) == 0) return true;
	}
	return false;
}

enum registry_status registry_state_enumerate(const struct registry_view* view,
		const struct registry_protocol_query* query, uint64_t offset, uint64_t size,
		struct registry_service_info* entries, uint64_t* out_returned, uint64_t* out_total) {
	uint64_t index = 0u;
	uint64_t total = 0u;
	uint64_t returned = 0u;
	if (view == NULL || !registry_state_query_valid(query) || (size != 0u && entries == NULL) || out_returned == NULL ||
			out_total == NULL)
		return REGISTRY_STATUS_INVALID_ARGUMENT;
	prune_dead_advertisements();
	for (struct registry_advertisement* ad = advertisements; ad != NULL; ad = ad->next) {
		if (advertisement_visible(ad, view) && query_matches(query, ad)) total++;
	}
	for (struct registry_advertisement* ad = advertisements; ad != NULL; ad = ad->next) {
		if (!advertisement_visible(ad, view) || !query_matches(query, ad)) continue;
		if (index++ < offset) continue;
		if (returned >= size) break;
		fill_service_info(ad, &entries[returned++]);
	}
	*out_returned = returned;
	*out_total = total;
	return REGISTRY_STATUS_OK;
}

static int browse_compare(const struct registry_browse_entry* left, const struct registry_browse_entry* right) {
	if (left->kind < right->kind) return -1;
	if (left->kind > right->kind) return 1;
	int comparison = strcmp(left->name, right->name);
	if (comparison != 0) return comparison;
	if (left->major < right->major) return -1;
	if (left->major > right->major) return 1;
	if (left->minor < right->minor) return -1;
	if (left->minor > right->minor) return 1;
	return 0;
}

static enum registry_status browse_add(struct registry_browse_entry** values, size_t* count, size_t* capacity,
		const struct registry_browse_entry* candidate) {
	for (size_t i = 0u; i < *count; i++) {
		if (browse_compare(&(*values)[i], candidate) == 0) return REGISTRY_STATUS_OK;
	}
	if (*count == *capacity) {
		size_t new_capacity = *capacity == 0u ? 8u : *capacity * 2u;
		if (new_capacity < *capacity || new_capacity > SIZE_MAX / sizeof(**values)) return REGISTRY_STATUS_NO_MEMORY;
		void* grown = realloc(*values, new_capacity * sizeof(**values));
		if (grown == NULL) return REGISTRY_STATUS_NO_MEMORY;
		*values = grown;
		*capacity = new_capacity;
	}
	size_t position = *count;
	while (position != 0u && browse_compare(candidate, &(*values)[position - 1u]) < 0) {
		(*values)[position] = (*values)[position - 1u];
		position--;
	}
	(*values)[position] = *candidate;
	(*count)++;
	return REGISTRY_STATUS_OK;
}

enum registry_status registry_state_browse(const struct registry_view* view, const char* namespace_path,
		uint64_t offset, uint64_t size, struct registry_browse_entry* entries, uint64_t* out_returned,
		uint64_t* out_total) {
	struct registry_browse_entry* values = NULL;
	size_t count = 0u;
	size_t capacity = 0u;
	size_t namespace_length;
	enum registry_status status = REGISTRY_STATUS_OK;

	if (view == NULL || !registry_state_namespace_valid(namespace_path, true) || (size != 0u && entries == NULL) ||
			out_returned == NULL || out_total == NULL)
		return REGISTRY_STATUS_INVALID_ARGUMENT;
	namespace_length = strlen(namespace_path);
	prune_dead_advertisements();
	for (struct registry_advertisement* ad = advertisements; ad != NULL; ad = ad->next) {
		const char* remainder;
		const char* slash;
		struct registry_browse_entry candidate = {0};
		if (!advertisement_visible(ad, view)) continue;
		if (namespace_length == 0u) {
			remainder = ad->selector.namespace_path;
		}
		else {
			if (!string_has_prefix(ad->selector.namespace_path, namespace_path, namespace_length)) continue;
			if (ad->selector.namespace_path[namespace_length] == '\0') {
				candidate.kind = REGISTRY_BROWSE_PROTOCOL;
				candidate.major = ad->selector.major;
				candidate.minor = ad->minor;
				(void)strlcpy(candidate.name, ad->selector.protocol, sizeof(candidate.name));
				status = browse_add(&values, &count, &capacity, &candidate);
				if (status != REGISTRY_STATUS_OK) break;
				continue;
			}
			if (ad->selector.namespace_path[namespace_length] != '/') continue;
			remainder = ad->selector.namespace_path + namespace_length + 1u;
		}
		slash = remainder;
		while (*slash != '\0' && *slash != '/') slash++;
		candidate.kind = REGISTRY_BROWSE_NAMESPACE;
		size_t component_length = (size_t)(slash - remainder);
		memcpy(candidate.name, remainder, component_length);
		candidate.name[component_length] = '\0';
		status = browse_add(&values, &count, &capacity, &candidate);
		if (status != REGISTRY_STATUS_OK) break;
	}
	if (status == REGISTRY_STATUS_OK) {
		uint64_t available = offset >= count ? 0u : (uint64_t)count - offset;
		uint64_t returned = available < size ? available : size;
		if (returned != 0u) memcpy(entries, values + (size_t)offset, (size_t)returned * sizeof(*entries));
		*out_returned = returned;
		*out_total = count;
	}
	free(values);
	return status;
}

enum registry_status registry_state_watch(process_id_t registry_pid, process_id_t owner,
		const struct registry_view* view, const struct registry_protocol_query* query, cap_id_t context_capability,
		cap_id_t signal_capability, uint64_t* out_subscription_id, uint64_t* out_counter) {
	struct registry_state_watch* watch;
	struct signal_send_response response;
	bool valid = false;
	if (registry_endpoint == CHANNEL_ID_INVALID || owner == PROCESS_PID_INVALID || view == NULL ||
			!registry_state_query_valid(query) || signal_capability == CAP_ID_INVALID || out_subscription_id == NULL ||
			out_counter == NULL)
		return REGISTRY_STATUS_INVALID_ARGUMENT;
	if (cap_valid(signal_capability, &valid) != SYSCALL_STATUS_OK || !valid) return REGISTRY_STATUS_INVALID_ARGUMENT;
	watch = malloc(sizeof(*watch));
	if (watch == NULL) return REGISTRY_STATUS_NO_MEMORY;
	if (next_watch_id == 0u || next_watch_id == UINT64_MAX) {
		free(watch);
		return REGISTRY_STATUS_RESOURCE_FAILURE;
	}
	*watch = (struct registry_state_watch){
		.id = next_watch_id++,
		.owner = owner,
		.query = *query,
		.view = *view,
		.context_capability = context_capability,
		.signal_capability = signal_capability,
		.counter = 1u,
		.next = watches,
	};
	/* Retain a same-object child of the exact bypass grant. A normal drop
	 * preserves the watch, full revocation removes its authority. */
	if (view->bypass != 0u &&
			cap_delegate(view->bypass_cap, registry_pid, CAP_CALL, &watch->bypass_guard) != SYSCALL_STATUS_OK) {
		free(watch);
		return REGISTRY_STATUS_DENIED;
	}
	if (!publish_liveness_object(owner, &watch->liveness_object_id)) {
		if (watch->bypass_guard != CAP_ID_INVALID) (void)cap_drop(watch->bypass_guard);
		free(watch);
		return REGISTRY_STATUS_RESOURCE_FAILURE;
	}
	watches = watch;
	if (signal_send(signal_capability, 1u, 0u, 0u, 0u, SIGNAL_SEND_FLAG_COALESCE, &response) != SYSCALL_STATUS_OK) {
		remove_watch(&watches);
		return REGISTRY_STATUS_DELIVERY_FAILED;
	}
	*out_subscription_id = watch->id;
	*out_counter = watch->counter;
	return REGISTRY_STATUS_OK;
}

enum registry_status registry_state_unwatch_prepare(
		process_id_t owner, uint64_t subscription_id, struct registry_unwatch_transaction** out_transaction) {
	struct registry_state_watch** cursor;
	struct registry_unwatch_transaction* transaction;

	if (owner == PROCESS_PID_INVALID || subscription_id == 0u || out_transaction == NULL)
		return REGISTRY_STATUS_INVALID_ARGUMENT;
	*out_transaction = NULL;
	cursor = &watches;
	while (*cursor != NULL && (*cursor)->id != subscription_id) cursor = &(*cursor)->next;
	if (*cursor == NULL) return REGISTRY_STATUS_NOT_FOUND;
	if ((*cursor)->owner != owner) return REGISTRY_STATUS_DENIED;
	transaction = malloc(sizeof(*transaction));
	if (transaction == NULL) return REGISTRY_STATUS_NO_MEMORY;
	*transaction = (struct registry_unwatch_transaction){.cursor = cursor, .removed = *cursor};
	*out_transaction = transaction;
	return REGISTRY_STATUS_OK;
}

void registry_state_unwatch_finish(struct registry_unwatch_transaction* transaction, bool commit) {
	if (transaction == NULL) return;
	if (commit && *transaction->cursor == transaction->removed) remove_watch(transaction->cursor);
	free(transaction);
}

void registry_state_discard_watch(process_id_t owner, uint64_t subscription_id) {
	struct registry_state_watch** cursor = &watches;

	while (*cursor != NULL && (*cursor)->id != subscription_id) cursor = &(*cursor)->next;
	if (*cursor != NULL && (*cursor)->owner == owner) remove_watch(cursor);
}

void registry_state_handle_channel_event(const struct channel_event* event) {
	struct registry_advertisement** advertisement_cursor;
	struct registry_state_watch** cursor;

	if (event == NULL || event->type != CHANNEL_EVENT_CAP_ZERO_GRANTS || event->reserved != 0u ||
			event->object_id <= REGISTRY_GLOBAL_PUBLICATION_OBJECT_ID)
		return;
	advertisement_cursor = &advertisements;
	while (*advertisement_cursor != NULL && (*advertisement_cursor)->liveness_object_id != event->object_id &&
			(*advertisement_cursor)->authority_object_id != event->object_id)
		advertisement_cursor = &(*advertisement_cursor)->next;
	if (*advertisement_cursor != NULL) {
		struct registry_advertisement* removed = *advertisement_cursor;
		*advertisement_cursor = removed->next;
		(void)cap_unpublish(registry_endpoint, removed->liveness_object_id);
		(void)cap_unpublish(registry_endpoint, removed->authority_object_id);
		(void)cap_drop(removed->capability);
		notify_watches(removed, NULL, NULL);
		free(removed);
		return;
	}
	cursor = &watches;
	while (*cursor != NULL && (*cursor)->liveness_object_id != event->object_id) cursor = &(*cursor)->next;
	if (*cursor != NULL) remove_watch(cursor);
}
