#pragma once

#include <base/channel.h>
#include <base/syscall.h>

#include "policy.h"

#define IDENTITY_MAX_CONTEXTS 1024u
#define IDENTITY_MAX_AUTHORIZATIONS 2048u
#define IDENTITY_MAX_AUTH_WORKERS 8u

struct identity_context_record;
struct identity_authorization;

struct identity_manager {
	channel_id_t endpoint;
	process_id_t pid;
	process_id_t context_provider_pid;
	cap_id_t self;
	cap_id_t context_provider;
	cap_id_t authenticator;
	environment_id_t environment;
	uint64_t next_object, revision;
	uint64_t authenticator_generation;
	struct identity_policy* policy;
	struct identity_context_record* contexts;
	struct identity_authorization* authorizations;
	size_t context_count, authorization_count;
	size_t authentication_workers;
	bool state_locked, shutting_down;
};

/* Initializes the manager and publishes its public, admin, and binder grants.
 * On success, takes ownership of policy and the supplied local grants. */
syscall_status_t identity_manager_initialize(struct identity_manager* manager, channel_id_t endpoint, process_id_t pid,
		cap_id_t self, cap_id_t provider, process_id_t provider_pid, environment_id_t environment,
		struct identity_policy* policy, process_id_t bootstrap, cap_id_t* public_cap, cap_id_t* admin_cap,
		cap_id_t* binder_cap);

/* Dispatches one validated capability request. */
void identity_manager_dispatch(struct identity_manager* manager, const struct cap_request* call, const void* data);

/* Collects bindings and authorizations after a capability lifecycle event. */
void identity_manager_handle_event(struct identity_manager* manager, const struct channel_event* event);

/* Revokes published grants and releases all manager-owned resources. */
void identity_manager_destroy(struct identity_manager* manager);
