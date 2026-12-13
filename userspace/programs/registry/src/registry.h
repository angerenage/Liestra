#pragma once

#include <stdbool.h>

#include <base/channel.h>

#include <protocol/context_manager.h>
#include <runtime/registry_publication.h>

struct registry_view {
	environment_id_t environment;
	context_id_t context;
	uint64_t bypass;
	cap_id_t bypass_cap;
};

struct registry_scope_key {
	enum registry_scope scope;
	struct registry_view view;
};

/* Immutable snapshot for a factory invocation outside the catalogue loop. */
struct registry_factory_job {
	cap_id_t self;
	cap_call_id_t call_id;
	process_id_t target;
	process_id_t owner;
	cap_id_t context;
	cap_id_t factory;
	cap_id_t advertised_factory;
	cap_id_t authority_guard;
	cap_id_t bypass_guard;
	cap_rights_t rights;
	bool privileged;
	struct registry_service_info info;
};

struct registry_advertise_transaction;
struct registry_withdraw_transaction;
struct registry_unwatch_transaction;

/* Bind registry state to the server channel used for watch-owner liveness objects. */
bool registry_state_initialize(channel_id_t endpoint, cap_id_t self);

/* Global advertisements require the independent publication authority. */
bool registry_publication_allows_global(uint64_t object_id, cap_rights_t rights);

/* Verify a context grant delegated by the caller and issued by the trusted provider. */
enum registry_status registry_context_resolve(cap_id_t self, cap_id_t provider, process_id_t caller, cap_id_t context,
		cap_rights_t rights, struct registry_view* out);

/* Resolve a local scope from an exact, directly delegated Context Manager grant. */
enum registry_status registry_scope_resolve(cap_id_t self, cap_id_t provider, process_id_t caller, cap_id_t authority,
		enum registry_scope scope, struct registry_scope_key* out);

/* Prepare an advertisement change without publishing it before reply acknowledgement. */
enum registry_status registry_state_advertise_prepare(process_id_t registry_pid, process_id_t owner,
		cap_id_t publication, const struct registry_scope_key* scope, const struct registry_service_selector* selector,
		uint32_t minor, cap_id_t factory, cap_rights_t registry_rights, cap_rights_t client_rights,
		struct registry_advertise_transaction** out_transaction);

/* Commit an acknowledged advertisement change or discard it after reply rejection. */
void registry_state_advertise_finish(struct registry_advertise_transaction* transaction, bool commit);

/* Prepare withdrawal without removing the advertisement before reply acknowledgement. */
enum registry_status registry_state_withdraw_prepare(process_id_t owner, const struct registry_scope_key* scope,
		const struct registry_service_selector* selector, struct registry_withdraw_transaction** out_transaction);

/* Commit an acknowledged withdrawal or leave the advertisement unchanged. */
void registry_state_withdraw_finish(struct registry_withdraw_transaction* transaction, bool commit);

/* Resolve a compatible factory and take a private grant for an in-flight call. */
enum registry_status registry_state_select(process_id_t registry_pid, const struct registry_view* view,
		const struct registry_protocol_query* query, const char* service, struct registry_factory_job* job);

/* Start a bounded independent factory invocation; owns the job grants on success. */
enum registry_status registry_factory_start(const struct registry_factory_job* job);

/* Report whether one exact service is currently advertised. */
bool registry_state_contains(const struct registry_service_selector* selector);

/* Fetch an offset/size page of compatible service metadata and the current total. */
enum registry_status registry_state_enumerate(const struct registry_view* view,
		const struct registry_protocol_query* query, uint64_t offset, uint64_t size,
		struct registry_service_info* entries, uint64_t* out_returned, uint64_t* out_total);

/* Fetch an offset/size page of immediate children below a namespace. */
enum registry_status registry_state_browse(const struct registry_view* view, const char* namespace_path,
		uint64_t offset, uint64_t size, struct registry_browse_entry* entries, uint64_t* out_returned,
		uint64_t* out_total);

/* Register a protocol watch and send its initial counter value. */
enum registry_status registry_state_watch(process_id_t registry_pid, process_id_t owner,
		const struct registry_view* view, const struct registry_protocol_query* query, cap_id_t context_capability,
		cap_id_t signal_capability, uint64_t* out_subscription_id, uint64_t* out_counter);

/* Prepare watch removal without changing state before reply acknowledgement. */
enum registry_status registry_state_unwatch_prepare(
		process_id_t owner, uint64_t subscription_id, struct registry_unwatch_transaction** out_transaction);

/* Commit an acknowledged watch removal or leave the watch unchanged. */
void registry_state_unwatch_finish(struct registry_unwatch_transaction* transaction, bool commit);

/* Remove a newly-created watch after its registration reply is rejected. */
void registry_state_discard_watch(process_id_t owner, uint64_t subscription_id);

/* Retire a watch after its owner loses the corresponding liveness grant. */
void registry_state_handle_channel_event(const struct channel_event* event);

/* Validate a normalized namespace path, optionally accepting the root path. */
bool registry_state_namespace_valid(const char* namespace_path, bool allow_root);

/* Validate one protocol, service, or namespace-component name. */
bool registry_state_name_valid(const char* name);

/* Validate all names carried by a protocol query. */
bool registry_state_query_valid(const struct registry_protocol_query* query);

/* Validate all names carried by a service selector. */
bool registry_state_selector_valid(const struct registry_service_selector* selector);
