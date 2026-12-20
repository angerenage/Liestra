#pragma once

#include <base/channel.h>
#include <base/process_domain.h>

#include <protocol/context_manager.h>

#include "credentials.h"

#define SESSION_MAX_SESSIONS 256u
#define SESSION_MAX_WORKERS 4u
#define SESSION_MAX_FRONTEND_CLAIMS (SESSION_MAX_SESSIONS + SESSION_MAX_WORKERS)

struct session_record;

/* Check that the provisioned sessions domain is an active environment child. */
bool session_manager_valid_domain(const struct environment_info* environment, const struct process_domain_info* domain);

/* A claim remains reserved until the manager has dropped the frontend grant. */
struct session_frontend_claim {
	cap_id_t capability;
	bool orphaned;
	bool retrying;
};

/* The state lock protects session lists, references, worker counts and claims.
 * Workers hold references while making blocking calls outside the lock. */
struct session_manager {
	channel_id_t endpoint;
	process_id_t pid;
	process_id_t context_provider_pid;
	process_id_t identity_manager_pid;
	cap_id_t self;
	cap_id_t environment_cap;
	cap_id_t domain_cap;
	cap_id_t identity_binder;
	environment_id_t environment;
	struct session_credentials* credentials;

	struct session_record* sessions;
	struct session_record* cleanup_pending;
	struct session_frontend_claim frontends[SESSION_MAX_FRONTEND_CLAIMS];
	uint64_t next_object;
	size_t session_count;
	size_t pending_opens;
	size_t cleanup_count;
	size_t workers;
	bool state_locked;
	bool shutting_down;
	bool cleanup_worker;
};

/* The caller retains the supplied resources. Initialization publishes the manager grant. */
syscall_status_t session_manager_initialize(struct session_manager* manager, channel_id_t endpoint, process_id_t pid,
		cap_id_t self, process_id_t context_pid, process_id_t identity_pid, cap_id_t environment_cap,
		cap_id_t domain_cap, cap_id_t identity_binder, environment_id_t environment,
		struct session_credentials* credentials, process_id_t bootstrap, cap_id_t* out);

/* Dispatch one capability request. */
void session_manager_dispatch(struct session_manager* manager, const struct cap_request* call, const void* data);

/* Handle a capability lifecycle event and collect revoked sessions. */
void session_manager_handle_event(struct session_manager* manager, const struct channel_event* event);

/* Start the bounded liveness monitor for session frontends. */
syscall_status_t session_manager_start_monitor(struct session_manager* manager);

/* Collect sessions whose authorization or frontend has been revoked. */
void session_manager_poll(struct session_manager* manager);

/* Stop admission and begin tearing down sessions, including with workers in flight. */
void session_manager_destroy(struct session_manager* manager);
