#pragma once

/*
 * Context management capability protocol.
 *
 * The context manager provides environments and contexts through
 * distinct capability objects. Environments group contexts and
 * are associated with a kernel process domain.
 *
 * Contexts represent identities and authorities independently
 * of process membership. Creating or acquiring a context derives a grant
 * from the calling environment grant. The manager removes the catalogue
 * entry and shadow anchor once the context has no grants or admitted calls.
 *
 * Access to environments and contexts is controlled exclusively
 * through capabilities. Object identifiers do not confer authority.
 *
 * Current specification version: 1.0-beta
 */

#include <stdint.h>

#include <base/cap.h>
#include <base/process_domain.h>

/* Registry identity of the context manager service. */
#define CONTEXT_MANAGER_NAMESPACE "system"
#define CONTEXT_MANAGER_PROTOCOL_NAME "context-manager"
#define CONTEXT_MANAGER_SERVICE_NAME "default"

/* Public discovery never exposes administrative environment-creation rights. */
#define CONTEXT_MANAGER_CLIENT_RIGHTS ((cap_rights_t)(CAP_CALL))

#define CONTEXT_MANAGER_OBJECT_ID 1u
#define CONTEXT_MANAGER_NAME_MAX 63u
#define CONTEXT_MANAGER_HOST_ENVIRONMENT_ID 2u

typedef uint64_t environment_id_t;
typedef uint64_t context_id_t;

#define ENVIRONMENT_ID_INVALID ((environment_id_t)0u)
#define CONTEXT_ID_INVALID ((context_id_t)0u)

#define CONTEXT_MANAGER_FULL_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_ALLOCATE | CAP_DELEGATE | CAP_REVOKE))
#define ENVIRONMENT_FULL_RIGHTS                                                                                        \
	((cap_rights_t)(CAP_CALL | CAP_READ | CAP_ALLOCATE | CAP_MANAGE | CAP_DERIVE | CAP_DELEGATE | CAP_REVOKE))
#define CONTEXT_FULL_RIGHTS                                                                                            \
	((cap_rights_t)(CAP_CALL | CAP_READ | CAP_EXEC | CAP_DERIVE | CAP_DELEGATE | CAP_REVOKE | CAP_MANAGE))
#define CONTEXT_DEFAULT_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_EXEC | CAP_DERIVE | CAP_DELEGATE))

enum context_manager_op {
	CONTEXT_MANAGER_OP_CREATE_ENVIRONMENT = 0u,
};

enum environment_op {
	ENVIRONMENT_OP_INFO = 1u,
	ENVIRONMENT_OP_CREATE_CONTEXT = 2u,
	ENVIRONMENT_OP_LIST_CONTEXTS = 3u,
	ENVIRONMENT_OP_ACQUIRE_CONTEXT = 4u,
	ENVIRONMENT_OP_ACQUIRE_DOMAIN = 5u,
};

enum context_op {
	CONTEXT_OP_INFO = 6u,
	CONTEXT_OP_ISSUE,
};

struct context_manager_request_header {
	uint32_t op;
};

/* Names are optional labels, NUL-terminated within the fixed-size field. */
struct context_manager_create_environment_request {
	struct context_manager_request_header header;
	char name[CONTEXT_MANAGER_NAME_MAX + 1u];
};

struct environment_info {
	environment_id_t id;
	process_domain_id_t domain_id;
	uint64_t context_count;
	char name[CONTEXT_MANAGER_NAME_MAX + 1u];
};

struct context_info {
	context_id_t id;
	environment_id_t environment_id;
	cap_rights_t default_rights;
	char name[CONTEXT_MANAGER_NAME_MAX + 1u];
};

struct environment_create_context_request {
	struct context_manager_request_header header;
	cap_rights_t default_rights;
	char name[CONTEXT_MANAGER_NAME_MAX + 1u];
};

/* The result is a page of context_info records; the byte count determines the
 * number returned. Pagination does not provide a stable snapshot. */
struct environment_list_contexts_request {
	struct context_manager_request_header header;
	uint64_t offset;
	uint64_t capacity;
};

struct environment_acquire_context_request {
	struct context_manager_request_header header;
	context_id_t id;
	cap_rights_t rights;
};

struct environment_acquire_domain_request {
	struct context_manager_request_header header;
	cap_rights_t rights;
};

/* Issue ordinary target-context rights under a distinct lifetime parent. */
struct context_issue_request {
	struct context_manager_request_header header;
	cap_id_t parent;
	process_id_t target;
	cap_rights_t rights;
};

struct context_manager_cap_response {
	cap_id_t capability;
};

struct context_manager_create_response {
	cap_id_t capability;
	cap_id_t shadow;
};

/* Bootstrap only (not an RPC): main receives init PID as argv[0], then the
 * root domain, ready Signal and Registry shadow allocator application grants.
 * Ready payload: manager, Host environment, Host shadow authority. */
enum context_manager_startup_capability {
	CONTEXT_MANAGER_STARTUP_ROOT_DOMAIN = 0u,
	CONTEXT_MANAGER_STARTUP_READY,
	CONTEXT_MANAGER_STARTUP_SHADOW_ALLOCATOR,
	CONTEXT_MANAGER_STARTUP_CAPABILITY_COUNT,
};
