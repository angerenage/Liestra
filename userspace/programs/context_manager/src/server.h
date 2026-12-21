#pragma once

#include <stdbool.h>

#include <base/channel.h>
#include <base/syscall.h>

#include <protocol/context_manager.h>

struct context_record;
struct environment_record;
struct inspection_record;

/* Catalogue state is serialized by the dispatcher/creation-worker lock. */
struct context_manager {
	channel_id_t endpoint;
	cap_id_t root_domain;
	cap_id_t shadow_allocator;
	cap_id_t self;
	process_id_t pid;
	uint64_t next_id;
	struct environment_record* environments;
	struct inspection_record* inspections;
	uint64_t inspection_factory;
	process_id_t registry_pid;
	bool advertised;
};

/* Takes ownership of root_domain on success. Publishes the bootstrap grants directly to init. */
syscall_status_t context_manager_initialize(struct context_manager* manager, channel_id_t endpoint,
		cap_id_t root_domain, process_id_t init_pid, cap_id_t* out_manager, cap_id_t* out_host);

/* Advertise a restricted manager grant through the runtime registry. */
syscall_status_t context_manager_advertise(struct context_manager* manager);

/* Dispatches incoming capability requests. */
void context_manager_dispatch(struct context_manager* manager, const struct cap_request* call, const void* data);

/* Handles incoming channel events. */
void context_manager_handle_event(struct context_manager* manager, const struct channel_event* event);

/* Called on shutdown after stopping dispatch, invalidates all provider objects. */
void context_manager_destroy(struct context_manager* manager);

/* Runs the context manager server. */
int context_manager_server_run(process_id_t init_pid, cap_id_t root_domain, cap_id_t ready, cap_id_t shadow_allocator);
