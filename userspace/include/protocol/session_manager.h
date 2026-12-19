#pragma once

/*
 * Session management for one environment. All operations require CAP_CALL;
 * object IDs are labels and do not confer authority.
 *
 * Current specification version: 1.0-beta
 */

#include <protocol/identity_manager.h>

#define SESSION_MANAGER_NAMESPACE "system"
#define SESSION_MANAGER_PROTOCOL_NAME "session-manager"
#define SESSION_MANAGER_SERVICE_NAME "default"
#define SESSION_MANAGER_OBJECT_ID 1u

#define SESSION_MANAGER_FULL_RIGHTS                                                                                    \
	((cap_rights_t)(CAP_CALL | CAP_READ | CAP_EXEC | CAP_MANAGE | CAP_DELEGATE | CAP_REVOKE))
#define SESSION_MANAGER_CLIENT_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_DELEGATE))
#define SESSION_AUTHENTICATOR_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_MANAGE))

/* Session ownership grants do not expose the manager's derivation anchor. */
#define SESSION_CLIENT_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_DESTROY | CAP_DELEGATE))
#define SESSION_DOMAIN_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_EXEC | CAP_DELEGATE))
#define SESSION_FRONTEND_RIGHTS ((cap_rights_t)CAP_CALL)

#define SESSION_PASSWORD_MAX 256u
#define SESSION_CONFIG_PATH_MAX 255u
#define SESSION_CONFIG_MAX_SIZE (1024u * 1024u)

typedef uint64_t session_id_t;
#define SESSION_ID_INVALID ((session_id_t)0u)

enum session_manager_op {
	SESSION_MANAGER_OP_OPEN = 0u,
	SESSION_MANAGER_OP_LIST_SESSIONS,
	SESSION_MANAGER_OP_AUTHENTICATE,
	SESSION_OP_GET_INFO,
	SESSION_OP_CLOSE,
};

struct session_request_header {
	uint32_t op;
};

/* frontend must be directly delegated to the Session Manager by the caller. */
struct session_open_request {
	struct session_request_header header;
	identity_uid_t uid;
	cap_id_t frontend;
};

struct session_open_response {
	cap_id_t session;
	cap_id_t context;
	cap_id_t domain;
};

/* The response is a page of session_info records, not a stable snapshot. */
struct session_list_request {
	struct session_request_header header;
	uint64_t offset;
	uint64_t capacity;
};

/* Only the trusted Identity Manager may supply the original requester PID. */
struct session_authenticate_request {
	struct session_request_header header;
	identity_uid_t uid;
	process_id_t requester;
};

struct session_info {
	session_id_t id;
	environment_id_t environment;
	context_id_t context;
	process_domain_id_t domain;
	identity_uid_t uid;
	uint32_t reserved;
};

/* A trusted frontend receives this call directly from the Session Manager.
 * It must authenticate the manager's caller PID before returning a credential.
 * A rejected or cancelled prompt is an error reply. */
enum session_frontend_purpose {
	SESSION_FRONTEND_OPEN = 0u,
	SESSION_FRONTEND_AUTHENTICATE,
};

struct session_frontend_request {
	uint32_t purpose;
	identity_uid_t uid;
	process_id_t requester;
};

/* secret contains exactly length bytes; it is not a NUL-terminated string. */
struct session_frontend_response {
	uint32_t length;
	uint8_t secret[SESSION_PASSWORD_MAX];
};

/* Bootstrap only: launcher PID, Context Manager PID and credential path are
 * argv[0..2]. Ready payload: manager grant, environment ID, zero, zero. */
enum session_manager_startup_capability {
	SESSION_STARTUP_CONTEXT_PROVIDER = 0u,
	SESSION_STARTUP_ENVIRONMENT,
	SESSION_STARTUP_SESSIONS_DOMAIN,
	SESSION_STARTUP_IDENTITY_BINDER,
	SESSION_STARTUP_READY,
	SESSION_STARTUP_CAPABILITY_COUNT,
};

#define SESSION_STARTUP_ENVIRONMENT_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_ALLOCATE | CAP_DERIVE))
#define SESSION_STARTUP_DOMAIN_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_ALLOCATE))
