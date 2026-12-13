#pragma once

#include <runtime/registry_shadow.h>

#include "registry.h"

/* Initialize the shadow subsystem with the endpoint and process ID of the Registry. */
void registry_shadow_initialize(channel_id_t endpoint, process_id_t pid, cap_id_t self);

/* Prune all dead policies and authorities. */
void registry_shadow_prune(void);

/* Handle a channel event from the Registry. */
bool registry_shadow_handle_event(const struct channel_event* event);

/* Check if the given object is a configuration authority. */
bool registry_shadow_is_authority(uint64_t object);

/* Check if the given object is a bypass authority. */
bool registry_shadow_is_bypass(uint64_t object);

/* Bind a view to the given request, if the request is a bypass authority. */
bool registry_shadow_bind_view(const struct cap_request* request, struct registry_view* view);

/* Check if the given view is a live bypass view with a scope that matches the policy scope. */
bool registry_shadow_view_valid(const struct registry_view* view);

/* Check if the given view and scope are visible to the given service selector. */
bool registry_shadow_allows(
		enum registry_scope scope, const struct registry_view* view, const struct registry_service_selector* selector);

/* Check if the given view and scope are visible to the given service selector. */
bool registry_shadow_scope_visible(const struct registry_view* view, const struct registry_scope_key* scope,
		const struct registry_service_selector* selector);

/* Dispatch a capability request to the shadow subsystem. */
bool registry_shadow_dispatch(const struct cap_request* request, const void* data);

/* Notify the shadow subsystem that the registry state has changed. */
void registry_state_shadow_changed(const struct registry_scope_key* scope);

/* Allocate a new object ID for the registry state. */
uint64_t registry_state_allocate_object_id(void);
