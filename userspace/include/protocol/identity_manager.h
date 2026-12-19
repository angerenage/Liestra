#pragma once

/*
 * Persistent identity and group policy, independent of process membership.
 * IDs are scoped to this manager's environment. A context is a runtime
 * identity proof, not a persistent UID/GID. Authorization returns an opaque
 * derivation grant, elevation returns an ordinary target-context grant.
 *
 * Current specification version: 1.0-beta
 */

#include <protocol/context_manager.h>

#define IDENTITY_MANAGER_NAMESPACE "system"
#define IDENTITY_MANAGER_PROTOCOL_NAME "identity-manager"
#define IDENTITY_MANAGER_SERVICE_NAME "default"

typedef uint32_t identity_uid_t;
typedef uint32_t identity_gid_t;
#define IDENTITY_ID_INVALID UINT32_MAX
#define IDENTITY_NAME_MAX 63u
#define IDENTITY_HOME_MAX 255u
#define IDENTITY_CONFIG_PATH_MAX 255u
#define IDENTITY_CONFIG_MAX_SIZE (1024u * 1024u)
#define IDENTITY_PUBLIC_OBJECT_ID 1u
#define IDENTITY_ADMIN_OBJECT_ID 2u
#define IDENTITY_BINDER_OBJECT_ID 3u
#define IDENTITY_PUBLIC_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_DELEGATE))
#define IDENTITY_ADMIN_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_WRITE | CAP_DELEGATE | CAP_REVOKE))
#define IDENTITY_BINDER_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_WRITE | CAP_DELEGATE | CAP_REVOKE))
#define IDENTITY_CONTEXT_PROOF_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ))
#define IDENTITY_CONTEXT_SOURCE_RIGHTS ((cap_rights_t)(IDENTITY_CONTEXT_PROOF_RIGHTS | CAP_DERIVE))
#define IDENTITY_CONTEXT_ADMIN_RIGHTS ((cap_rights_t)(CONTEXT_DEFAULT_RIGHTS | CAP_MANAGE))
#define IDENTITY_AUTHORIZATION_RIGHTS ((cap_rights_t)CAP_DERIVE)
#define IDENTITY_AUTHENTICATOR_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_MANAGE))

/* The three administrative/public grants share this catalogue protocol. */
enum identity_op {
	IDENTITY_OP_GET_INFO = 0u,
	IDENTITY_OP_LIST_USERS,
	IDENTITY_OP_LIST_GROUPS,
	IDENTITY_OP_LIST_MEMBERSHIPS,
	IDENTITY_OP_LIST_RELATIONS,
	IDENTITY_OP_GET_CONTEXT,
	IDENTITY_OP_LIST_CONTEXTS,
	IDENTITY_OP_SET_USER,
	IDENTITY_OP_SET_GROUP,
	IDENTITY_OP_AUTHORIZE,
	IDENTITY_OP_ELEVATE,
	IDENTITY_OP_RELOAD,
	IDENTITY_OP_SET_AUTHENTICATOR,
};

enum identity_relation_kind {
	IDENTITY_RELATION_MEMBER = 0u,
	IDENTITY_RELATION_CONTAINS,
	IDENTITY_RELATION_ANY = UINT32_MAX,
};

struct identity_request_header {
	uint32_t op;
};

/* The path is relative to the VFS root. */
struct identity_reload_request {
	struct identity_request_header header;
	char path[IDENTITY_CONFIG_PATH_MAX + 1u];
};

struct identity_cap_response {
	cap_id_t capability;
};

struct identity_namespace_info {
	environment_id_t environment;
	process_id_t manager_pid;
	uint64_t revision;
	uint64_t user_count;
	uint64_t group_count;
};

struct identity_user_info {
	identity_uid_t uid;
	identity_gid_t primary_gid;
	char name[IDENTITY_NAME_MAX + 1u];
	char home[IDENTITY_HOME_MAX + 1u];
};

struct identity_group_info {
	identity_gid_t gid;
	char name[IDENTITY_NAME_MAX + 1u];
};

struct identity_membership {
	identity_uid_t uid;
	identity_gid_t gid;
};

struct identity_relation {
	identity_gid_t from;
	identity_gid_t to;
	enum identity_relation_kind kind;
};

/* Each context may represent one UID and one GID. Each GID is associated
 * with at most one context per manager. UID association is not unique. */
struct identity_context_info {
	context_id_t context;
	identity_uid_t uid;
	identity_gid_t gid;
};

/* Unspecified numeric criteria are INVALID; an empty name matches all.
 * Offset counts matching records, not underlying catalogue entries.
 * Context listing requires a delegated source proof unless using ADMIN.
 * Unused filter fields must be INVALID (or empty for name). */
struct identity_filter {
	identity_uid_t uid;
	identity_gid_t gid;
	identity_gid_t related_gid;
	uint32_t relation_kind;
	context_id_t context;
	char name[IDENTITY_NAME_MAX + 1u];
};

#define IDENTITY_FILTER_INIT                                                                                           \
	{.uid = IDENTITY_ID_INVALID,                                                                                       \
		.gid = IDENTITY_ID_INVALID,                                                                                    \
		.related_gid = IDENTITY_ID_INVALID,                                                                            \
		.relation_kind = IDENTITY_RELATION_ANY,                                                                        \
		.context = CONTEXT_ID_INVALID}

struct identity_list_request {
	struct identity_request_header header;
	uint64_t offset;
	uint64_t capacity;
	struct identity_filter filter;
	cap_id_t source_context;
};

struct identity_context_request {
	struct identity_request_header header;
	cap_id_t context;
};

struct identity_set_request {
	struct identity_request_header header;
	cap_id_t context;
	uint32_t id; /* INVALID removes association; BINDER only. */
};

/* Authorize direct UID or effective group membership (not containment).
 * Exactly one selector is valid. The returned grant has CAP_DERIVE only. */
struct identity_authorize_request {
	struct identity_request_header header;
	cap_id_t context;
	identity_uid_t uid;
	identity_gid_t gid;
};

/* The source needs a group path to gid. A different target UID requires authentication. */
struct identity_elevate_request {
	struct identity_request_header header;
	cap_id_t source_context;
	identity_gid_t gid;
	cap_rights_t rights;
};

/* ADMIN installs a directly delegated Session Manager grant; INVALID clears it. */
struct identity_set_authenticator_request {
	struct identity_request_header header;
	cap_id_t authenticator;
};

/* Bootstrap only: init PID, Context Manager PID and initial configuration path are argv[0..2].
 * Ready payload: public, admin, binder, environment ID. */
enum identity_startup_capability {
	IDENTITY_STARTUP_CONTEXT_PROVIDER = 0u,
	IDENTITY_STARTUP_ENVIRONMENT,
	IDENTITY_STARTUP_READY,
	IDENTITY_STARTUP_CAPABILITY_COUNT,
};
