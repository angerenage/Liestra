#include <setjmp.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <system/signal.h>
#include <system/thread.h>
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
static struct environment_info received_info;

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
	(void)parent;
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
	cr_assert_eq(scope, REGISTRY_SCOPE_ENVIRONMENT);
	cr_assert_neq(environment, ENVIRONMENT_ID_INVALID);
	cr_assert_eq(context, CONTEXT_ID_INVALID);
	cr_assert_eq(target, CALLER);
	cr_assert_neq(anchor, CAP_ID_INVALID);
	*out = next_grant++;
	return (struct registry_call_result){.status = REGISTRY_STATUS_OK, .transport_status = SYSCALL_STATUS_OK};
}

syscall_status_t channel_reply(cap_call_id_t call, const void* data, size_t size, syscall_status_t status) {
	(void)call;
	reply_status = status;
	reply_size = size;
	if (size == sizeof(received_info)) memcpy(&received_info, data, size);
	return reject_reply ? SYSCALL_STATUS_FAILED : SYSCALL_STATUS_OK;
}

/* The remaining entry points are not exercised by this dispatcher test. */
syscall_status_t cap_unpublish_if_unused(channel_id_t endpoint, uint64_t object) {
	(void)endpoint;
	(void)object;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t cap_delegate(cap_id_t cap, process_id_t target, cap_rights_t rights, cap_id_t* out) {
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

syscall_status_t process_self_info(struct self_info* out) {
	(void)out;
	return SYSCALL_STATUS_FAILED;
}

syscall_status_t process_validate_capability(cap_id_t self, cap_id_t cap, cap_rights_t rights, bool* valid) {
	(void)self;
	(void)cap;
	(void)rights;
	*valid = false;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_delegated_capability(
		cap_id_t self, cap_id_t cap, cap_rights_t rights, process_id_t delegator, cap_id_t provider, bool* valid) {
	(void)delegator;
	(void)provider;
	return process_validate_capability(self, cap, rights, valid);
}

struct registry_call_result registry_advertise(
		const struct registry_service_selector* selector, uint32_t minor, cap_id_t cap, cap_rights_t rights) {
	(void)selector;
	(void)minor;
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

static void environment_info(struct context_manager* manager, environment_id_t id) {
	const struct context_manager_request_header req = {.op = ENVIRONMENT_OP_INFO};
	const struct cap_request call = {
		.caller = CALLER,
		.object_id = id,
		.cap_id = next_grant++,
		.rights = CAP_CALL | CAP_READ,
		.request_size = sizeof(req),
		.response_capacity = sizeof(received_info),
	};
	context_manager_dispatch(manager, &call, &req);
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
	cr_assert_eq(received_info.id, CONTEXT_MANAGER_HOST_ENVIRONMENT_ID);

	/* Creation must still work after rolling back the rejected reply. */
	environment_id_t new_id = manager.next_id;
	create_environment(&manager, manager_cap);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_neq(manager.environments, host);
	environment_info(&manager, new_id);
	cr_assert_eq(reply_status, SYSCALL_STATUS_OK);
	cr_assert_eq(received_info.id, new_id);
	context_manager_destroy(&manager);
}
