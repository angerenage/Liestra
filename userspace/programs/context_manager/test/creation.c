#include <setjmp.h>
#include <string.h>

#include <protocol/process_inspection.h>
#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <system/signal.h>
#include <system/thread.h>
#include <runtime/registry_publication.h>
#include <runtime/registry_shadow.h>

#include <criterion/criterion.h>

#include "server.h"

#define ENDPOINT 1u
#define ROOT_DOMAIN 2u
#define CHILD_DOMAIN 3u
#define CALLER 4u
#define SELF 5u
#define ALLOCATOR 6u

struct shadow_creation_job;

static jmp_buf worker_exit;
static cap_id_t next_grant = 100u;
static bool reject_reply;
static syscall_status_t reply_status;
static size_t reply_size;
static uint64_t unpublished[16];
static size_t unpublished_count;
static unsigned child_domain_drops;
static bool inspection_mode;
static struct context_info inspection_context;
static cap_id_t inspection_parent;
static cap_id_t listed_domain;
static bool listed_recursive;
static uint64_t unused_context, unused_environment;
static union {
	struct environment_info environment;
	struct context_info contexts[2];
	struct context_manager_create_response created;
} received;

cap_id_t registry_get_capability(void) {
	return CAP_ID_INVALID;
}

cap_id_t registry_get_publication_capability(void) {
	return CAP_ID_INVALID;
}

syscall_status_t cap_call(cap_id_t cap, const void* req, size_t req_size, void* out, size_t capacity, size_t* size) {
	if (inspection_mode && cap == 55u && req_size == sizeof(struct context_manager_request_header) &&
			((const struct context_manager_request_header*)req)->op == CONTEXT_OP_INFO &&
			capacity >= sizeof(inspection_context)) {
		*(struct context_info*)out = inspection_context;
		*size = sizeof(inspection_context);
		return SYSCALL_STATUS_OK;
	}
	(void)cap;
	(void)req;
	(void)req_size;
	(void)out;
	(void)capacity;
	(void)size;
	return SYSCALL_STATUS_UNAVAILABLE;
}

struct registry_call_result registry_advertise_factory_in_scope(enum registry_scope scope, cap_id_t authority,
		const struct registry_service_selector* selector, cap_id_t factory, cap_rights_t registry_rights,
		cap_rights_t client_rights) {
	(void)scope;
	(void)authority;
	(void)selector;
	(void)factory;
	(void)registry_rights;
	(void)client_rights;
	return (struct registry_call_result){.status = REGISTRY_STATUS_DENIED};
}

syscall_status_t process_domain_list_children(cap_id_t cap, bool recursive, size_t offset,
		struct process_domain_info* out, size_t capacity, size_t* returned) {
	(void)cap;
	(void)recursive;
	(void)offset;
	(void)out;
	(void)capacity;
	*returned = 0u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_acquire_child(
		cap_id_t cap, process_domain_id_t id, cap_rights_t rights, cap_id_t* out) {
	(void)cap;
	(void)id;
	(void)rights;
	(void)out;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t process_domain_list_processes(cap_id_t cap, bool recursive, size_t offset,
		struct process_domain_process_info* out, size_t capacity, size_t* returned) {
	listed_domain = cap;
	listed_recursive = recursive;
	(void)offset;
	(void)out;
	(void)capacity;
	*returned = 0u;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_get_info(cap_id_t cap, struct process_domain_info* out) {
	*out = (struct process_domain_info){
		.id = cap,
		.parent_id = cap == ROOT_DOMAIN ? PROCESS_DOMAIN_ID_INVALID : ROOT_DOMAIN,
		.state = PROCESS_DOMAIN_ACTIVE,
	};
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_domain_create(cap_id_t parent, cap_id_t* out) {
	cr_assert_eq(parent, ROOT_DOMAIN);
	*out = CHILD_DOMAIN;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_publish(channel_id_t endpoint, uint64_t object, process_id_t target, cap_rights_t rights,
		cap_id_t parent, cap_id_t* out) {
	(void)object;
	(void)target;
	(void)rights;
	if (inspection_mode && parent == 55u) inspection_parent = parent;
	cr_assert_eq(endpoint, ENDPOINT);
	*out = next_grant++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish(channel_id_t endpoint, uint64_t object) {
	cr_assert_eq(endpoint, ENDPOINT);
	cr_assert(unpublished_count < sizeof(unpublished) / sizeof(*unpublished));
	unpublished[unpublished_count++] = object;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	if (cap == CHILD_DOMAIN) child_domain_drops++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_valid(cap_id_t cap, bool* valid) {
	*valid = cap != CAP_ID_INVALID;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_spawn_detached_thread(
		cap_id_t self, uintptr_t entry, const void* arg, size_t size, const char* name, size_t length) {
	(void)size;
	(void)name;
	(void)length;
	cr_assert_eq(self, SELF);
	if (setjmp(worker_exit) == 0) ((void (*)(const struct shadow_creation_job*))entry)(arg);
	return SYSCALL_STATUS_OK;
}

_Noreturn void thread_exit(uintptr_t code) {
	cr_assert_eq(code, 0u);
	longjmp(worker_exit, 1);
}

struct registry_call_result registry_create_shadow(cap_id_t allocator, enum registry_scope scope,
		environment_id_t environment, context_id_t context, process_id_t target, cap_id_t anchor, cap_id_t* out) {
	cr_assert_eq(allocator, ALLOCATOR);
	cr_assert_neq(environment, ENVIRONMENT_ID_INVALID);
	cr_assert_eq(scope, context == CONTEXT_ID_INVALID ? REGISTRY_SCOPE_ENVIRONMENT : REGISTRY_SCOPE_CONTEXT);
	cr_assert_eq(target, CALLER);
	cr_assert_neq(anchor, CAP_ID_INVALID);
	*out = next_grant++;
	return (struct registry_call_result){.status = REGISTRY_STATUS_OK, .transport_status = SYSCALL_STATUS_OK};
}

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	reply_status = status;
	reply_size = size;
	cr_assert_leq(size, sizeof(received));
	if (size != 0u) memcpy(&received, data, size);
	return reject_reply ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

syscall_status_t cap_unpublish_if_unused(channel_id_t endpoint, uint64_t object) {
	cr_assert_eq(endpoint, ENDPOINT);
	return object == unused_context || object == unused_environment ? SYSCALL_STATUS_OK : SYSCALL_STATUS_UNAVAILABLE;
}

/* The remaining entry points are not exercised by these dispatcher tests. */
syscall_status_t cap_delegate(cap_id_t cap, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	if (inspection_mode) {
		(void)cap;
		(void)target;
		(void)rights;
		*out = next_grant++;
		return SYSCALL_STATUS_OK;
	}
	(void)cap;
	(void)target;
	(void)rights;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	(void)cap;
	(void)rights;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t cap_revoke_if_unused(cap_id_t cap) {
	(void)cap;
	return SYSCALL_STATUS_UNAVAILABLE;
}

syscall_status_t process_self_info(struct self_info* out) {
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t process_validate_capability(cap_id_t self, cap_id_t cap, cap_rights_t rights, bool* valid) {
	(void)self;
	(void)cap;
	(void)rights;
	*valid = inspection_mode;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_delegated_capability(
		cap_id_t self, cap_id_t cap, cap_rights_t rights, process_id_t delegator, cap_id_t provider, bool* valid) {
	(void)delegator;
	(void)provider;
	return process_validate_capability(self, cap, rights, valid);
}

struct registry_call_result registry_advertise(
		const struct registry_service_selector* selector, cap_id_t cap, cap_rights_t rights) {
	(void)selector;
	(void)cap;
	(void)rights;
	return (struct registry_call_result){.status = REGISTRY_STATUS_DENIED};
}

syscall_status_t channel_create(channel_id_t* out, cap_id_t* activity) {
	(void)out;
	(void)activity;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t channel_destroy(channel_id_t endpoint) {
	(void)endpoint;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t channel_recv(
		channel_id_t endpoint, struct cap_request* out, void* buffer, size_t size, bool* received) {
	(void)endpoint;
	(void)out;
	(void)buffer;
	(void)size;
	(void)received;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t channel_event_recv(channel_id_t endpoint, struct channel_event* out, bool* received) {
	(void)endpoint;
	(void)out;
	(void)received;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t signal_send(cap_id_t cap, uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint32_t flags,
		struct signal_send_response* out) {
	(void)cap;
	(void)arg0;
	(void)arg1;
	(void)arg2;
	(void)arg3;
	(void)flags;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t signal_wait(cap_id_t cap, struct signal_message* out) {
	(void)cap;
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

static void create_environment(struct context_manager* manager, cap_id_t cap) {
	const struct context_manager_create_environment_request req = {
		.header = {.op = CONTEXT_MANAGER_OP_CREATE_ENVIRONMENT}, .name = "test"
	};
	const struct cap_request call = {
		.caller = CALLER,
		.object_id = CONTEXT_MANAGER_OBJECT_ID,
		.cap_id = cap,
		.rights = CONTEXT_MANAGER_FULL_RIGHTS,
		.request_size = sizeof(req),
		.response_capacity = sizeof(struct context_manager_create_response),
	};
	context_manager_dispatch(manager, &call, &req);
}

static void environment_call(struct context_manager* manager, environment_id_t id, cap_id_t cap, const void* req,
		size_t size, size_t capacity) {
	const struct cap_request call = {
		.caller = CALLER,
		.object_id = id,
		.cap_id = cap,
		.rights = ENVIRONMENT_FULL_RIGHTS,
		.request_size = size,
		.response_capacity = capacity,
	};
	context_manager_dispatch(manager, &call, req);
}

static void environment_info(struct context_manager* manager, environment_id_t id) {
	const struct context_manager_request_header req = {.op = ENVIRONMENT_OP_INFO};
	environment_call(manager, id, next_grant++, &req, sizeof(req), sizeof(received.environment));
}

Test(context_manager_creation, failed_reply_preserves_environment_list) {
	struct context_manager manager = {0};
	cap_id_t manager_cap, host_cap;
	cr_assert_eq(context_manager_initialize(&manager, ENDPOINT, ROOT_DOMAIN, CALLER, &manager_cap, &host_cap),
			SYSCALL_STATUS_OK);
	manager.self = SELF;
	manager.pid = CALLER;
	manager.shadow_allocator = ALLOCATOR;
	struct environment_record* host = manager.environments;
	environment_id_t failed_id = manager.next_id;
	reject_reply = true;
	create_environment(&manager, manager_cap);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(reply_size, sizeof(struct context_manager_create_response));
	reject_reply = false;
	cr_assert_eq(manager.environments, host);
	cr_assert_eq(unpublished_count, 2u);
	cr_assert_eq(unpublished[0], failed_id);
	cr_assert_eq(unpublished[1], failed_id + 1u);
	cr_assert_eq(child_domain_drops, 1u);
	environment_info(&manager, failed_id);
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	environment_info(&manager, CONTEXT_MANAGER_HOST_ENVIRONMENT_ID);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(received.environment.id, CONTEXT_MANAGER_HOST_ENVIRONMENT_ID);

	/* Creation must still work after rolling back the rejected reply. */
	environment_id_t new_id = manager.next_id;
	create_environment(&manager, manager_cap);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_neq(manager.environments, host);
	environment_info(&manager, new_id);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(received.environment.id, new_id);
	context_manager_destroy(&manager);
}

static context_id_t create_context(struct context_manager* manager, environment_id_t id, cap_id_t env) {
	const struct environment_create_context_request req = {
		.header = {.op = ENVIRONMENT_OP_CREATE_CONTEXT},
		.default_rights = CONTEXT_DEFAULT_RIGHTS,
	};
	context_id_t context = manager->next_id;
	environment_call(manager, id, env, &req, sizeof(req), sizeof(received.created));
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_neq(received.created.capability, CAP_ID_INVALID);
	cr_assert_neq(received.created.shadow, CAP_ID_INVALID);
	return context;
}

static void zero_grants(struct context_manager* manager, uint64_t object) {
	const struct channel_event event = {.type = CHANNEL_EVENT_CAP_ZERO_GRANTS, .object_id = object};
	context_manager_handle_event(manager, &event);
}

Test(context_manager_inspection, scopes_grants_to_authenticated_environment) {
	struct context_manager manager = {0};
	cap_id_t manager_cap, host;
	cr_assert_eq(context_manager_initialize(&manager, ENDPOINT, ROOT_DOMAIN, CALLER, &manager_cap, &host),
			SYSCALL_STATUS_OK);
	manager.self = SELF;
	manager.pid = CALLER;
	manager.shadow_allocator = ALLOCATOR;
	environment_id_t env = manager.next_id;
	create_environment(&manager, manager_cap);
	context_id_t context = create_context(&manager, env, received.created.capability);
	manager.inspection_factory = manager.next_id++;
	manager.registry_pid = 99u;
	inspection_context = (struct context_info){.id = context, .environment_id = env};
	inspection_mode = true;
	inspection_parent = CAP_ID_INVALID;
	uint64_t object = manager.next_id;
	const struct registry_factory_acquire_request request = {
		.op = REGISTRY_FACTORY_OP_ACQUIRE, .context_cap = 55u, .rights = PROCESS_INSPECTION_RIGHTS | CAP_DELEGATE
	};
	struct cap_request call = {
		.caller = 99u,
		.object_id = manager.inspection_factory,
		.cap_id = 1u,
		.rights = CAP_CALL,
		.request_size = sizeof(request),
		.response_capacity = sizeof(struct registry_factory_acquire_response)
	};
	context_manager_dispatch(&manager, &call, &request);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(inspection_parent, 55u);
	const struct registry_factory_finish_request finish = {.op = REGISTRY_FACTORY_OP_FINISH, .context_cap = 55u};
	call.request_size = sizeof(finish);
	call.response_capacity = 0u;
	context_manager_dispatch(&manager, &call, &finish);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	struct process_inspection_list_request list = {.op = PROCESS_INSPECTION_OP_LIST, .recursive = 1u, .capacity = 0u};
	call = (struct cap_request){
		.caller = CALLER,
		.object_id = object,
		.cap_id = 77u,
		.rights = PROCESS_INSPECTION_RIGHTS,
		.request_size = sizeof(list)
	};
	context_manager_dispatch(&manager, &call, &list);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(listed_domain, CHILD_DOMAIN);
	cr_assert(listed_recursive);
	list.environment = CONTEXT_MANAGER_HOST_ENVIRONMENT_ID;
	context_manager_dispatch(&manager, &call, &list);
	cr_assert_eq(reply_status, SYSCALL_STATUS_DENIED);
	list.environment = ENVIRONMENT_ID_INVALID;
	list.domain = 999u;
	context_manager_dispatch(&manager, &call, &list);
	cr_assert_eq(reply_status, SYSCALL_STATUS_DENIED);
	call.rights = CAP_CALL;
	context_manager_dispatch(&manager, &call, &list);
	cr_assert_eq(reply_status, SYSCALL_STATUS_DENIED);
	call.rights = PROCESS_INSPECTION_RIGHTS;
	list.domain = PROCESS_DOMAIN_ID_INVALID;
	list.recursive = 2u;
	context_manager_dispatch(&manager, &call, &list);
	cr_assert_eq(reply_status, SYSCALL_STATUS_BAD_ARGUMENT);
	list.recursive = 0u;
	list.capacity = CAP_MAX_RESPONSE_SIZE / sizeof(struct process_domain_process_info) + 1u;
	context_manager_dispatch(&manager, &call, &list);
	cr_assert_eq(reply_status, SYSCALL_STATUS_BAD_ARGUMENT);
	unused_context = object;
	zero_grants(&manager, object);
	list.capacity = 0u;
	context_manager_dispatch(&manager, &call, &list);
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	inspection_mode = false;
	context_manager_destroy(&manager);
}

Test(context_manager_creation, collects_unused_contexts_and_their_shadows_permanently) {
	struct context_manager manager = {0};
	cap_id_t manager_cap, host;
	cr_assert_eq(context_manager_initialize(&manager, ENDPOINT, ROOT_DOMAIN, CALLER, &manager_cap, &host),
			SYSCALL_STATUS_OK);
	manager.self = SELF;
	manager.pid = CALLER;
	manager.shadow_allocator = ALLOCATOR;
	environment_id_t id = CONTEXT_MANAGER_HOST_ENVIRONMENT_ID;
	context_id_t first = create_context(&manager, id, host);
	context_id_t second = create_context(&manager, id, host);
	const struct environment_acquire_context_request acquire = {
		.header = {.op = ENVIRONMENT_OP_ACQUIRE_CONTEXT},
		.id = first,
		.rights = CONTEXT_DEFAULT_RIGHTS,
	};
	const struct environment_list_contexts_request list = {
		.header = {.op = ENVIRONMENT_OP_LIST_CONTEXTS}, .capacity = 2u
	};

	/* A stale notification can race with a new grant or an admitted call. */
	zero_grants(&manager, first);
	environment_info(&manager, id);
	cr_assert_eq(received.environment.context_count, 2u);
	cr_assert_eq(unpublished_count, 0u);
	environment_call(&manager, id, host, &acquire, sizeof(acquire), sizeof(struct context_manager_cap_response));
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);

	unused_context = first;
	zero_grants(&manager, first);
	zero_grants(&manager, first);
	cr_assert_eq(unpublished_count, 1u);
	cr_assert_eq(unpublished[0], first + 1u);
	environment_info(&manager, id);
	cr_assert_eq(received.environment.context_count, 1u);
	environment_call(&manager, id, host, &list, sizeof(list), sizeof(received.contexts));
	cr_assert_eq(reply_size, sizeof(struct context_info));
	cr_assert_eq(received.contexts[0].id, second);
	environment_call(&manager, id, host, &acquire, sizeof(acquire), sizeof(struct context_manager_cap_response));
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);

	unused_context = second;
	unused_environment = id;
	zero_grants(&manager, second);
	environment_info(&manager, id);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(received.environment.context_count, 0u);
	environment_call(&manager, id, host, &list, sizeof(list), sizeof(received.contexts));
	cr_assert_eq(reply_size, 0u);

	/* The initial grant can disappear while creation is waiting for the Registry. */
	unused_context = manager.next_id;
	const struct environment_create_context_request create = {
		.header = {.op = ENVIRONMENT_OP_CREATE_CONTEXT},
		.default_rights = CONTEXT_DEFAULT_RIGHTS,
	};
	environment_call(&manager, id, host, &create, sizeof(create), sizeof(received.created));
	cr_assert_eq(reply_status, SYSCALL_STATUS_FAILED);
	environment_info(&manager, id);
	cr_assert_eq(received.environment.context_count, 0u);
	cr_assert_gt(create_context(&manager, id, host), second);
	context_manager_destroy(&manager);
}

Test(context_manager_creation, collects_an_unused_environment_after_its_last_context) {
	struct context_manager manager = {0};
	cap_id_t manager_cap, host;
	cr_assert_eq(context_manager_initialize(&manager, ENDPOINT, ROOT_DOMAIN, CALLER, &manager_cap, &host),
			SYSCALL_STATUS_OK);
	manager.self = SELF;
	manager.pid = CALLER;
	manager.shadow_allocator = ALLOCATOR;
	environment_id_t id = manager.next_id;
	create_environment(&manager, manager_cap);
	context_id_t context = create_context(&manager, id, received.created.capability);
	unused_environment = id;
	zero_grants(&manager, id);
	environment_info(&manager, id);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(received.environment.context_count, 1u);
	unused_context = context;
	zero_grants(&manager, context);
	cr_assert_eq(child_domain_drops, 1u);
	environment_info(&manager, id);
	cr_assert_eq(reply_status, SYSCALL_STATUS_UNAVAILABLE);
	context_manager_destroy(&manager);
}
