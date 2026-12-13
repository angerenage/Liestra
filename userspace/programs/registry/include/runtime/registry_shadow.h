#pragma once
#include <stdbool.h>

#include <protocol/context_manager.h>
#include <runtime/registry_publication.h>

#define REGISTRY_SHADOW_ALLOCATOR_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_ALLOCATE))
#define REGISTRY_SHADOW_FULL_RIGHTS                                                                                    \
	((cap_rights_t)(CAP_CALL | CAP_READ | CAP_WRITE | CAP_MANAGE | CAP_DERIVE | CAP_DELEGATE | CAP_REVOKE))
#define REGISTRY_BYPASS_FULL_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_DERIVE | CAP_DELEGATE | CAP_REVOKE))
#define REGISTRY_SHADOW_ANCHOR_RIGHTS ((cap_rights_t)CAP_DERIVE)

/* The allocator is reserved for the Context Manager. Scope IDs are supplied by
 * that trusted provider, the anchor binds the policy to its scope's lifetime. */
#define REGISTRY_OP_CREATE_SHADOW 22u

enum registry_shadow_op {
	REGISTRY_SHADOW_OP_INFO = 30u,
	REGISTRY_SHADOW_OP_LIST_RULES,
	REGISTRY_SHADOW_OP_ADD_RULE,
	REGISTRY_SHADOW_OP_REMOVE_RULE,
	REGISTRY_SHADOW_OP_CLEAR_RULES,
	REGISTRY_SHADOW_OP_SET_MODE,
	REGISTRY_SHADOW_OP_DERIVE,
	REGISTRY_SHADOW_OP_CREATE_BYPASS,
};

enum registry_shadow_mode {
	REGISTRY_SHADOW_WHITELIST = 0u,
	REGISTRY_SHADOW_BLACKLIST,
};

enum registry_shadow_rule_kind {
	REGISTRY_SHADOW_NAMESPACE = 0u,
	REGISTRY_SHADOW_PROTOCOL,
	REGISTRY_SHADOW_SERVICE,
};

/* Namespaces include their descendants. An empty namespace is the root.
 * Protocol and service rules are independent of every version number. */
struct registry_shadow_rule {
	enum registry_shadow_rule_kind kind;
	char namespace_path[REGISTRY_NAMESPACE_PATH_MAX + 1u];
	char protocol[REGISTRY_NAME_MAX + 1u];
	char service[REGISTRY_NAME_MAX + 1u];
};

struct registry_shadow_info {
	enum registry_scope scope;
	environment_id_t environment;
	context_id_t context;
	enum registry_shadow_mode mode;
	bool unrestricted;
};

struct registry_create_shadow_request {
	struct registry_request_header header;
	enum registry_scope scope;
	environment_id_t environment;
	context_id_t context;
	process_id_t target;
	cap_id_t anchor;
};

struct registry_shadow_cap_response {
	enum registry_status status;
	cap_id_t capability;
};

struct registry_shadow_info_response {
	enum registry_status status;
	struct registry_shadow_info info;
};

struct registry_shadow_list_request {
	struct registry_request_header header;
	uint64_t offset;
	uint64_t size;
};

struct registry_shadow_list_response {
	enum registry_status status;
	uint64_t total;
	uint64_t returned;
	struct registry_shadow_rule rules[];
};

struct registry_shadow_rule_request {
	struct registry_request_header header;
	struct registry_shadow_rule rule;
};

struct registry_shadow_mode_request {
	struct registry_request_header header;
	enum registry_shadow_mode mode;
};

/* The union of these selectors must be contained in the calling authority.
 * At least one selector is required (the root namespace means all services). */
struct registry_shadow_derive_request {
	struct registry_request_header header;
	cap_rights_t rights;
	uint64_t count;
	struct registry_shadow_rule rules[];
};

/* Create a new shadow registry instance. */
struct registry_call_result registry_create_shadow(cap_id_t allocator, enum registry_scope scope,
		environment_id_t environment, context_id_t context, process_id_t target, cap_id_t anchor, cap_id_t* out);

/* Fetch the current configuration authority information. */
struct registry_call_result registry_shadow_get_info(cap_id_t shadow, struct registry_shadow_info* out);

/* Enumerate the current configuration authority rules. */
struct registry_call_result registry_shadow_list_rules(cap_id_t shadow, uint64_t offset, uint64_t size,
		struct registry_shadow_rule* rules, uint64_t* out_returned, uint64_t* out_total);

/* Add a new rule to the configuration authority. */
struct registry_call_result registry_shadow_add_rule(cap_id_t shadow, const struct registry_shadow_rule* rule);

/* Remove a rule from the configuration authority. */
struct registry_call_result registry_shadow_remove_rule(cap_id_t shadow, const struct registry_shadow_rule* rule);

/* Clear all rules from the configuration authority. */
struct registry_call_result registry_shadow_clear_rules(cap_id_t shadow);

/* Set the mode of the configuration authority. */
struct registry_call_result registry_shadow_set_mode(cap_id_t shadow, enum registry_shadow_mode mode);

/* Derive a new capability from the configuration authority. */
struct registry_call_result registry_shadow_derive(
		cap_id_t shadow, const struct registry_shadow_rule* rules, size_t count, cap_rights_t rights, cap_id_t* out);

/* Create a new bypass capability for the configuration authority. */
struct registry_call_result registry_shadow_create_bypass(
		cap_id_t shadow, const struct registry_shadow_rule* rules, size_t count, cap_rights_t rights, cap_id_t* out);
