#include "factory.h"

#include <stdbool.h>
#include <stdlib.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/signal.h>
#include <system/thread.h>
#include <runtime/registry_publication.h>

struct static_factory {
	uint64_t object_id;
	process_id_t registry_pid;
	cap_id_t service;
	cap_rights_t rights;
	struct static_factory* next;
};

static struct static_factory* factories;
static channel_id_t factory_endpoint = CHANNEL_ID_INVALID;
static cap_id_t factory_activity = CAP_ID_INVALID;
static cap_id_t factory_self = CAP_ID_INVALID;
static uint64_t next_factory_id = 1u;
static bool factory_locked;

static void factory_lock(void) {
	while (__atomic_test_and_set(&factory_locked, __ATOMIC_ACQUIRE)) __asm__ volatile("" ::: "memory");
}

static void factory_unlock(void) {
	__atomic_clear(&factory_locked, __ATOMIC_RELEASE);
}

static struct static_factory* find_factory(uint64_t id) {
	struct static_factory* factory = factories;
	while (factory != NULL && factory->object_id != id) factory = factory->next;
	return factory;
}

static void retire_factory(uint64_t id, bool unused_only) {
	factory_lock();
	struct static_factory** cursor = &factories;
	while (*cursor != NULL && (*cursor)->object_id != id) cursor = &(*cursor)->next;
	if (*cursor != NULL) {
		syscall_status_t status =
				unused_only ? cap_unpublish_if_unused(factory_endpoint, id) : cap_unpublish(factory_endpoint, id);
		if (status == SYSCALL_STATUS_OK) {
			struct static_factory* removed = *cursor;
			*cursor = removed->next;
			(void)cap_drop(removed->service);
			free(removed);
		}
	}
	factory_unlock();
}

static void dispatch_factory(const struct cap_request* call, const void* data) {
	factory_lock();
	struct static_factory* factory = find_factory(call->object_id);
	factory_unlock();
	if (factory == NULL || call->caller != factory->registry_pid || (call->rights & CAP_CALL) == 0u ||
			call->request_size < sizeof(uint32_t)) {
		(void)channel_reply(call->call_id, NULL, 0u, SYSCALL_STATUS_DENIED);
		return;
	}
	const uint32_t op = *(const uint32_t*)data;
	if (op == REGISTRY_FACTORY_OP_FINISH && call->request_size == sizeof(struct registry_factory_finish_request)) {
		(void)channel_reply(call->call_id, NULL, 0u, SYSCALL_STATUS_OK);
		return;
	}
	if (op != REGISTRY_FACTORY_OP_ACQUIRE || call->request_size != sizeof(struct registry_factory_acquire_request) ||
			call->response_capacity < sizeof(struct registry_factory_acquire_response)) {
		(void)channel_reply(call->call_id, NULL, 0u, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	const struct registry_factory_acquire_request* request = data;
	bool valid = false;
	syscall_status_t status = process_validate_delegated_capability(
			factory_self, request->context_cap, REGISTRY_FACTORY_CONTEXT_RIGHTS, call->caller, CAP_ID_INVALID, &valid);
	if (status != SYSCALL_STATUS_OK || !valid) {
		(void)channel_reply(call->call_id, NULL, 0u, SYSCALL_STATUS_DENIED);
		return;
	}
	/* A fixed global service does not depend on the context. */
	(void)cap_drop(request->context_cap);
	struct registry_factory_acquire_response response = {0};
	bool service_live = false;
	status = cap_valid(factory->service, &service_live);
	if (status != SYSCALL_STATUS_OK || !service_live) status = SYSCALL_STATUS_UNAVAILABLE;
	else if (request->rights == 0u || (request->rights & CAP_DELEGATE) == 0u ||
			 (request->rights & ~factory->rights) != 0u)
		status = SYSCALL_STATUS_DENIED;
	else status = cap_delegate(factory->service, call->caller, request->rights, &response.capability);
	if (status == SYSCALL_STATUS_OK) {
		if (channel_reply(call->call_id, &response, sizeof(response), SYSCALL_STATUS_OK) != SYSCALL_STATUS_OK)
			(void)cap_revoke(response.capability, 0u);
	}
	else (void)channel_reply(call->call_id, NULL, 0u, status);
	if (!service_live) retire_factory(factory->object_id, false);
}

static void factory_worker(void) {
	union {
		uint32_t op;
		struct registry_factory_acquire_request acquire;
		struct registry_factory_finish_request finish;
	} buffer;
	for (;;) {
		bool received = false;
		do {
			struct cap_request call;
			if (channel_recv(factory_endpoint, &call, &buffer, sizeof(buffer), &received) != SYSCALL_STATUS_OK)
				process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
			if (received) dispatch_factory(&call, &buffer);
		} while (received);
		do {
			struct channel_event event;
			if (channel_event_recv(factory_endpoint, &event, &received) != SYSCALL_STATUS_OK)
				process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
			if (received && event.type == CHANNEL_EVENT_CAP_ZERO_GRANTS && event.reserved == 0u)
				retire_factory(event.object_id, true);
		} while (received);
		struct signal_message message;
		if (signal_wait(factory_activity, &message) != SYSCALL_STATUS_OK)
			process_exit(PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	}
}

/* Called under the factory lock. The worker observes the installed state before
 * servicing any published object. */
static syscall_status_t initialize_factory_worker(struct self_info* self) {
	if (factory_endpoint != CHANNEL_ID_INVALID) return SYSCALL_STATUS_OK;
	syscall_status_t status = channel_create(&factory_endpoint, &factory_activity);
	if (status != SYSCALL_STATUS_OK) return status;
	factory_self = self->self_cap;
	status = process_spawn_detached_thread(factory_self, (uintptr_t)factory_worker, NULL, 0u, NULL, 0u);
	if (status == SYSCALL_STATUS_OK) self->self_cap = CAP_ID_INVALID;
	else {
		(void)channel_destroy(factory_endpoint);
		(void)cap_drop(factory_activity);
		factory_endpoint = CHANNEL_ID_INVALID;
		factory_activity = factory_self = CAP_ID_INVALID;
	}
	return status;
}

syscall_status_t registry_static_factory_create(
		process_id_t registry_pid, cap_id_t service, cap_rights_t rights, cap_id_t* out_factory) {
	if (out_factory == NULL || service == CAP_ID_INVALID || registry_pid == PROCESS_PID_INVALID ||
			(rights & CAP_DELEGATE) == 0u)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	*out_factory = CAP_ID_INVALID;
	struct static_factory* factory = calloc(1u, sizeof(*factory));
	if (factory == NULL) return SYSCALL_STATUS_FAILED;
	struct self_info self = {0};
	syscall_status_t status = process_self_info(&self);
	if (status != SYSCALL_STATUS_OK) {
		free(factory);
		return status;
	}
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	factory->registry_pid = registry_pid;
	factory->rights = rights;
	status = cap_delegate(service, self.pid, rights, &factory->service);
	if (status == SYSCALL_STATUS_OK) {
		factory_lock();
		status = initialize_factory_worker(&self);
		if (status == SYSCALL_STATUS_OK) {
			if (next_factory_id == UINT64_MAX) status = SYSCALL_STATUS_FAILED;
			else {
				factory->object_id = next_factory_id++;
				status = cap_publish(factory_endpoint,
						factory->object_id,
						self.pid,
						REGISTRY_FACTORY_RIGHTS,
						CAP_ID_INVALID,
						out_factory);
				if (status == SYSCALL_STATUS_OK) {
					factory->next = factories;
					factories = factory;
				}
			}
		}
		factory_unlock();
	}
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (status != SYSCALL_STATUS_OK) {
		if (factory->service != CAP_ID_INVALID) (void)cap_drop(factory->service);
		free(factory);
	}
	return status;
}
