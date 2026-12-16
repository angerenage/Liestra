#pragma once

#include <runtime/registry.h>

/* Acquisition forwards a derivable context grant to the selected factory. */
#define REGISTRY_FACTORY_CONTEXT_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_DERIVE))
#define REGISTRY_FACTORY_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_DELEGATE))
#define REGISTRY_CONTEXT_PUBLICATION_RIGHTS REGISTRY_FACTORY_CONTEXT_RIGHTS
#define REGISTRY_ENVIRONMENT_PUBLICATION_RIGHTS ((cap_rights_t)(REGISTRY_CONTEXT_PUBLICATION_RIGHTS | CAP_MANAGE))

enum registry_publication_op {
	REGISTRY_OP_ADVERTISE = 20u,
	REGISTRY_OP_WITHDRAW,
};

/* Local scope IDs are resolved by the registry from the supplied authority. */
enum registry_scope {
	REGISTRY_SCOPE_GLOBAL = 0u,
	REGISTRY_SCOPE_ENVIRONMENT,
	REGISTRY_SCOPE_CONTEXT,
};

/* Private factory protocol: its capability is retained by the registry. */
enum registry_factory_op {
	REGISTRY_FACTORY_OP_ACQUIRE = 0u,
	REGISTRY_FACTORY_OP_FINISH,
};

struct registry_factory_acquire_request {
	uint32_t op;
	cap_id_t context_cap;
	cap_rights_t rights;
};

struct registry_factory_acquire_response {
	cap_id_t capability;
};

/* Release temporary source grants associated with this acquisition. The
 * context ID is a transaction key here, not an authority. This is idempotent. */
struct registry_factory_finish_request {
	uint32_t op;
	cap_id_t context_cap;
};

struct registry_advertise_request {
	struct registry_request_header header;
	enum registry_scope scope;
	cap_id_t authority;
	struct registry_service_selector selector;
	uint32_t minor;
	cap_id_t factory;
	cap_rights_t registry_rights;
	cap_rights_t client_rights;
};

struct registry_withdraw_request {
	struct registry_request_header header;
	enum registry_scope scope;
	cap_id_t authority;
	struct registry_service_selector selector;
};

/* Advertise a factory in the current context. */
struct registry_call_result registry_advertise_factory(const struct registry_service_selector* selector, uint32_t minor,
		cap_id_t factory, cap_rights_t registry_rights, cap_rights_t client_rights);

/* Select an explicit Global, Environment or Context authority. */
struct registry_call_result registry_advertise_factory_in_scope(enum registry_scope scope, cap_id_t authority,
		const struct registry_service_selector* selector, uint32_t minor, cap_id_t factory,
		cap_rights_t registry_rights, cap_rights_t client_rights);

/* Advertise a fixed service in an explicit context. */
struct registry_call_result registry_advertise_in_context(cap_id_t context,
		const struct registry_service_selector* selector, uint32_t minor, cap_id_t service_capability,
		cap_rights_t client_rights);

/* Advertise a fixed global service through a library-provided factory. */
struct registry_call_result registry_advertise(const struct registry_service_selector* selector, uint32_t minor,
		cap_id_t service_capability, cap_rights_t client_rights);

/* Advertise a fixed global service with a broader mask for privileged grants. */
struct registry_call_result registry_advertise_with_rights(const struct registry_service_selector* selector,
		uint32_t minor, cap_id_t service_capability, cap_rights_t registry_rights, cap_rights_t client_rights);

/* Advertise a fixed global service through a factory using an explicit publication authority. */
struct registry_call_result registry_advertise_with_authority(cap_id_t publication,
		const struct registry_service_selector* selector, uint32_t minor, cap_id_t service_capability,
		cap_rights_t registry_rights, cap_rights_t client_rights);

/* Remove the calling process's advertisement using its installed publication authority. */
struct registry_call_result registry_withdraw(const struct registry_service_selector* selector);

/* Remove the calling process's advertisement using an explicit publication authority. */
struct registry_call_result registry_withdraw_with_authority(
		cap_id_t publication, const struct registry_service_selector* selector);

/* Withdraw an advertisement in the selected scope, using its authority. */
struct registry_call_result registry_withdraw_in_scope(
		enum registry_scope scope, cap_id_t authority, const struct registry_service_selector* selector);
