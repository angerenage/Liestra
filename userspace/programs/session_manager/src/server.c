#include "server.h"

#include <stdlib.h>
#include <string.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <system/thread.h>
#include <system/time.h>
#include <runtime/context_manager.h>
#include <runtime/identity_manager.h>

#define SESSION_DOMAIN_ANCHOR_RIGHTS ((cap_rights_t)(SESSION_DOMAIN_RIGHTS | CAP_REVOKE))
#define SESSION_ANCHOR_RIGHTS ((cap_rights_t)(SESSION_CLIENT_RIGHTS | CAP_DERIVE | CAP_REVOKE))
#define SESSION_MEMBERSHIP_PAGE_SIZE 64u
_Static_assert(SESSION_MEMBERSHIP_PAGE_SIZE <= CAP_MAX_RESPONSE_SIZE / sizeof(struct process_domain_process_info),
		"session membership page exceeds capability response size");
#define SESSION_MEMBERSHIP_LIMIT 4096u
#define SESSION_CLEANUP_RETRY_MS 100u

struct session_record {
	struct session_info info;
	cap_id_t guard;
	cap_id_t context;
	cap_id_t shadow;
	cap_id_t authorization;
	cap_id_t domain;
	cap_id_t domain_anchor;
	cap_id_t frontend;

	/* The list or cleanup queue owns one reference. Authentication workers
	 * retain their own references until they finish using the record. */
	size_t references;
	bool closing;
	bool cleanup_registered;
	bool session_published;
	bool domain_terminated;
	bool domain_revoked;
	bool domain_anchor_revoked;
	bool context_revoked;
	bool authorization_dropped;
	bool shadow_dropped;
	bool frontend_dropped;
	struct session_record* next;
};

enum session_worker_kind {
	SESSION_WORKER_OPEN,
	SESSION_WORKER_AUTHENTICATE,
};

/* Thread startup copies this structure; it must not contain request pointers. */
struct session_worker_job {
	struct session_manager* manager;
	cap_call_id_t call;
	process_id_t caller;
	identity_uid_t uid;
	cap_id_t frontend;
	enum session_worker_kind kind;
};

static void state_lock(struct session_manager* manager) {
	while (__atomic_test_and_set(&manager->state_locked, __ATOMIC_ACQUIRE)) __asm__ volatile("" ::: "memory");
}

static void state_unlock(struct session_manager* manager) {
	__atomic_clear(&manager->state_locked, __ATOMIC_RELEASE);
}

static syscall_status_t reply_status(syscall_status_t status) {
	switch (status) {
	case SYSCALL_STATUS_OK:
	case SYSCALL_STATUS_BAD_ARGUMENT:
	case SYSCALL_STATUS_DENIED:
	case SYSCALL_STATUS_FAILED:
	case SYSCALL_STATUS_UNAVAILABLE:
		return status;
	default:
		return SYSCALL_STATUS_FAILED;
	}
}

static void reply_failure(cap_call_id_t call, syscall_status_t status) {
	(void)channel_reply(call, NULL, 0u, reply_status(status));
}

static bool require(const struct cap_request* call, cap_rights_t rights, size_t request_size, size_t response_size) {
	if ((call->rights & (CAP_CALL | rights)) != (CAP_CALL | rights)) {
		reply_failure(call->call_id, SYSCALL_STATUS_DENIED);
		return false;
	}
	if (call->request_size != request_size || call->response_capacity < response_size) {
		reply_failure(call->call_id, SYSCALL_STATUS_BAD_ARGUMENT);
		return false;
	}
	return true;
}

static bool capability_live(cap_id_t capability) {
	bool valid = false;
	return capability != CAP_ID_INVALID && cap_valid(capability, &valid) == SYSCALL_STATUS_OK && valid;
}

static bool capability_gone(cap_id_t capability) {
	if (capability == CAP_ID_INVALID) return true;
	bool valid = true;
	return cap_valid(capability, &valid) == SYSCALL_STATUS_OK && !valid;
}

static void release_record(struct session_manager* manager, struct session_record* record) {
	state_lock(manager);
	bool last_reference = --record->references == 0u;
	state_unlock(manager);
	if (last_reference) free(record);
}

/* Called under the state lock. A claim covers pending, active and closing
 * sessions, including a record temporarily removed from the cleanup queue. */
static struct session_frontend_claim* find_frontend(struct session_manager* manager, cap_id_t capability) {
	for (size_t i = 0u; i < SESSION_MAX_FRONTEND_CLAIMS; i++)
		if (manager->frontends[i].capability == capability) return &manager->frontends[i];
	return NULL;
}

static bool claim_frontend(struct session_manager* manager, cap_id_t capability) {
	if (find_frontend(manager, capability) != NULL) return false;

	for (size_t i = 0u; i < SESSION_MAX_FRONTEND_CLAIMS; i++) {
		if (manager->frontends[i].capability == CAP_ID_INVALID) {
			manager->frontends[i].capability = capability;
			return true;
		}
	}
	return false;
}

static bool drop_frontend(struct session_manager* manager, cap_id_t frontend) {
	syscall_status_t status = cap_drop(frontend);
	if (status != SYSCALL_STATUS_OK && !capability_gone(frontend)) return false;

	state_lock(manager);
	struct session_frontend_claim* claim = find_frontend(manager, frontend);
	if (claim != NULL) *claim = (struct session_frontend_claim){0};
	state_unlock(manager);
	return true;
}

static void schedule_cleanup(struct session_manager* manager);

static void drop_orphaned_frontend(struct session_manager* manager, cap_id_t frontend) {
	if (drop_frontend(manager, frontend)) return;

	state_lock(manager);
	struct session_frontend_claim* claim = find_frontend(manager, frontend);
	if (claim != NULL) claim->orphaned = true;
	state_unlock(manager);
	schedule_cleanup(manager);
}

static void retry_orphaned_frontends(struct session_manager* manager) {
	for (size_t i = 0u; i < SESSION_MAX_FRONTEND_CLAIMS; i++) {
		state_lock(manager);
		struct session_frontend_claim* claim = &manager->frontends[i];
		cap_id_t frontend = CAP_ID_INVALID;
		if (claim->orphaned && !claim->retrying) {
			claim->retrying = true;
			frontend = claim->capability;
		}
		state_unlock(manager);

		if (frontend == CAP_ID_INVALID) continue;
		bool dropped = drop_frontend(manager, frontend);
		if (!dropped) {
			state_lock(manager);
			claim->retrying = false;
			state_unlock(manager);
		}
	}
}

static bool revoke_owned(cap_id_t capability) {
	return capability == CAP_ID_INVALID || cap_revoke(capability, 0u) == SYSCALL_STATUS_OK ||
	       capability_gone(capability);
}

static bool drop_owned(cap_id_t capability) {
	return capability == CAP_ID_INVALID || cap_drop(capability) == SYSCALL_STATUS_OK || capability_gone(capability);
}

static bool cleanup_record(struct session_manager* manager, struct session_record* record) {
	state_lock(manager);
	if (!record->cleanup_registered) {
		record->cleanup_registered = true;
		manager->cleanup_count++;
	}
	state_unlock(manager);

	bool complete = true;
	if (record->session_published) {
		syscall_status_t status = cap_unpublish(manager->endpoint, record->info.id);
		if (status == SYSCALL_STATUS_OK || (status == SYSCALL_STATUS_BAD_ARGUMENT && capability_gone(record->guard)))
			record->session_published = false;
		else complete = false;
	}

	if (!record->domain_anchor_revoked) record->domain_anchor_revoked = revoke_owned(record->domain_anchor);
	if (!record->domain_anchor_revoked) complete = false;

	if (!record->domain_revoked && record->domain != CAP_ID_INVALID) {
		if (!record->domain_terminated)
			record->domain_terminated =
					process_domain_terminate(record->domain, PROCESS_EXIT_SUCCESS) == SYSCALL_STATUS_OK;
		if (record->domain_terminated) record->domain_revoked = revoke_owned(record->domain);
		if (!record->domain_revoked) complete = false;
	}

	if (!record->context_revoked) record->context_revoked = revoke_owned(record->context);
	if (!record->authorization_dropped) record->authorization_dropped = drop_owned(record->authorization);
	if (!record->shadow_dropped) record->shadow_dropped = drop_owned(record->shadow);
	if (!record->frontend_dropped) record->frontend_dropped = drop_frontend(manager, record->frontend);
	if (!record->context_revoked || !record->authorization_dropped || !record->shadow_dropped ||
			!record->frontend_dropped)
		complete = false;

	state_lock(manager);
	if (complete) manager->cleanup_count--;
	else {
		record->next = manager->cleanup_pending;
		manager->cleanup_pending = record;
	}
	state_unlock(manager);

	if (complete) release_record(manager, record);
	else schedule_cleanup(manager);
	return complete;
}

static void retry_cleanup(struct session_manager* manager) {
	state_lock(manager);
	struct session_record* pending = manager->cleanup_pending;
	manager->cleanup_pending = NULL;
	state_unlock(manager);

	while (pending != NULL) {
		struct session_record* next = pending->next;
		(void)cleanup_record(manager, pending);
		pending = next;
	}
	retry_orphaned_frontends(manager);
}

static bool cleanup_waiting(struct session_manager* manager) {
	if (manager->cleanup_pending != NULL) return true;
	for (size_t i = 0u; i < SESSION_MAX_FRONTEND_CLAIMS; i++)
		if (manager->frontends[i].orphaned) return true;
	return false;
}

static void cleanup_worker(struct session_manager* const* argument) {
	struct session_manager* manager = *argument;

	for (;;) {
		(void)sleep_ms(SESSION_CLEANUP_RETRY_MS);
		retry_cleanup(manager);

		state_lock(manager);
		bool stop = !cleanup_waiting(manager) || manager->shutting_down;
		if (stop) manager->cleanup_worker = false;
		state_unlock(manager);
		if (stop) thread_exit(0u);
	}
}

static void schedule_cleanup(struct session_manager* manager) {
	state_lock(manager);
	bool start = cleanup_waiting(manager) && !manager->cleanup_worker && !manager->shutting_down;
	if (start) manager->cleanup_worker = true;
	state_unlock(manager);

	if (!start) return;
	if (process_spawn_detached_thread(manager->self, (uintptr_t)cleanup_worker, &manager, sizeof(manager), NULL, 0u) !=
			SYSCALL_STATUS_OK) {
		state_lock(manager);
		manager->cleanup_worker = false;
		state_unlock(manager);
	}
}

static struct session_record* detach_session(struct session_manager* manager, session_id_t id) {
	struct session_record** cursor = &manager->sessions;
	while (*cursor != NULL && (*cursor)->info.id != id) cursor = &(*cursor)->next;
	if (*cursor == NULL) return NULL;

	struct session_record* record = *cursor;
	*cursor = record->next;
	record->closing = true;
	record->cleanup_registered = true;
	manager->session_count--;
	manager->cleanup_count++;
	return record;
}

static void collect_revoked_sessions(struct session_manager* manager) {
	for (;;) {
		state_lock(manager);
		struct session_record* record = manager->sessions;
		while (record != NULL && !capability_gone(record->guard) && !capability_gone(record->frontend))
			record = record->next;
		if (record != NULL) record = detach_session(manager, record->info.id);
		state_unlock(manager);

		if (record == NULL) return;
		(void)cleanup_record(manager, record);
	}
}

void session_manager_poll(struct session_manager* manager) {
	if (manager == NULL) return;
	retry_cleanup(manager);
	collect_revoked_sessions(manager);
	schedule_cleanup(manager);
}

static void monitor_frontends(struct session_manager* const* argument) {
	struct session_manager* manager = *argument;
	for (;;) {
		syscall_status_t status = sleep_ms(SESSION_CLEANUP_RETRY_MS);
		if (status == SYSCALL_STATUS_INTERRUPTED) continue;
		if (status != SYSCALL_STATUS_OK) {
			(void)process_kill(manager->self, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
			thread_exit(1u);
		}
		state_lock(manager);
		bool stopping = manager->shutting_down;
		state_unlock(manager);
		if (stopping) thread_exit(0u);
		session_manager_poll(manager);
	}
}

syscall_status_t session_manager_start_monitor(struct session_manager* manager) {
	if (manager == NULL || manager->self == CAP_ID_INVALID) return SYSCALL_STATUS_BAD_ARGUMENT;
	return process_spawn_detached_thread(
			manager->self, (uintptr_t)monitor_frontends, &manager, sizeof(manager), NULL, 0u);
}

static bool domain_contains_caller(cap_id_t domain, process_id_t caller) {
	struct process_domain_process_info page[SESSION_MEMBERSHIP_PAGE_SIZE];

	for (size_t offset = 0u; offset < SESSION_MEMBERSHIP_LIMIT; offset += SESSION_MEMBERSHIP_PAGE_SIZE) {
		size_t count = 0u;
		if (process_domain_list_processes(domain, true, offset, page, SESSION_MEMBERSHIP_PAGE_SIZE, &count) !=
				SYSCALL_STATUS_OK)
			return false;

		for (size_t i = 0u; i < count; i++)
			if (page[i].pid == caller) return true;
		if (count < SESSION_MEMBERSHIP_PAGE_SIZE) return false;
	}
	return false;
}

static struct session_record* find_caller_session(struct session_manager* manager, process_id_t caller) {
	struct session_record* candidates[SESSION_MAX_SESSIONS];
	size_t count = 0u;

	state_lock(manager);
	for (struct session_record* record = manager->sessions; record != NULL && count < SESSION_MAX_SESSIONS;
			record = record->next) {
		record->references++;
		candidates[count++] = record;
	}
	state_unlock(manager);

	struct session_record* found = NULL;
	for (size_t i = 0u; i < count; i++) {
		struct session_record* record = candidates[i];
		if (found == NULL && domain_contains_caller(record->domain, caller)) found = record;
		else release_record(manager, record);
	}
	return found;
}

static syscall_status_t create_context(
		struct session_manager* manager, struct session_record* record, identity_uid_t uid) {
	syscall_status_t status = environment_create_context(
			manager->environment_cap, NULL, CONTEXT_DEFAULT_RIGHTS, &record->context, &record->shadow);
	if (status != SYSCALL_STATUS_OK) return status;

	struct context_info info;
	status = context_get_info(record->context, &info);
	if (status != SYSCALL_STATUS_OK) return status;
	if (info.environment_id != manager->environment || info.id == CONTEXT_ID_INVALID) return SYSCALL_STATUS_DENIED;

	record->info.context = info.id;
	status = identity_set_user(manager->identity_binder, record->context, uid);
	if (status != SYSCALL_STATUS_OK) return status;

	return identity_authorize(
			manager->identity_binder, record->context, uid, IDENTITY_ID_INVALID, &record->authorization);
}

static syscall_status_t create_domain(struct session_manager* manager, struct session_record* record) {
	syscall_status_t status = process_domain_create(manager->domain_cap, &record->domain);
	if (status != SYSCALL_STATUS_OK) return status;

	struct process_domain_info info;
	status = process_domain_get_info(record->domain, &info);
	if (status != SYSCALL_STATUS_OK) return status;
	if (info.id == PROCESS_DOMAIN_ID_INVALID || info.state != PROCESS_DOMAIN_ACTIVE) return SYSCALL_STATUS_FAILED;

	record->info.domain = info.id;
	return SYSCALL_STATUS_OK;
}

static syscall_status_t publish_session(struct session_manager* manager, struct session_record* record,
		process_id_t caller, struct session_open_response* response) {
	state_lock(manager);
	if (manager->next_object == UINT64_MAX) {
		state_unlock(manager);
		return SYSCALL_STATUS_FAILED;
	}
	record->info.id = manager->next_object++;
	state_unlock(manager);

	syscall_status_t status = cap_publish(manager->endpoint,
			record->info.id,
			manager->pid,
			SESSION_ANCHOR_RIGHTS,
			record->authorization,
			&record->guard);
	if (status != SYSCALL_STATUS_OK) return status;
	record->session_published = true;

	status = cap_delegate(record->guard, caller, SESSION_CLIENT_RIGHTS, &response->session);
	if (status != SYSCALL_STATUS_OK) return status;

	status = context_issue(record->context,
			manager->context_provider_pid,
			record->guard,
			caller,
			CONTEXT_DEFAULT_RIGHTS,
			&response->context);
	if (status != SYSCALL_STATUS_OK) return status;

	status = cap_delegate(record->domain, manager->pid, SESSION_DOMAIN_ANCHOR_RIGHTS, &record->domain_anchor);
	if (status != SYSCALL_STATUS_OK) return status;

	status = cap_delegate(record->domain_anchor, caller, SESSION_DOMAIN_RIGHTS, &response->domain);
	if (status != SYSCALL_STATUS_OK) return status;
	if (!capability_live(record->guard) || !capability_live(record->context) || !capability_live(record->domain) ||
			!capability_live(record->frontend))
		return SYSCALL_STATUS_DENIED;

	status = cap_drop(record->authorization);
	if (status != SYSCALL_STATUS_OK) return status;
	record->authorization_dropped = true;
	return SYSCALL_STATUS_OK;
}

static syscall_status_t commit_session(struct session_manager* manager, struct session_record* record,
		cap_call_id_t call, const struct session_open_response* response, bool* replied) {
	state_lock(manager);
	if (manager->shutting_down || !capability_live(record->guard) || !capability_live(record->frontend)) {
		state_unlock(manager);
		return SYSCALL_STATUS_DENIED;
	}

	record->next = manager->sessions;
	manager->sessions = record;
	manager->session_count++;
	*replied = true;
	bool delivered = channel_reply(call, response, sizeof(*response), SYSCALL_STATUS_OK) == SYSCALL_STATUS_OK;
	if (!delivered) (void)detach_session(manager, record->info.id);
	state_unlock(manager);

	return delivered ? SYSCALL_STATUS_OK : SYSCALL_STATUS_UNAVAILABLE;
}

static void open_session(const struct session_worker_job* job) {
	struct session_manager* manager = job->manager;
	struct session_record* record = calloc(1u, sizeof(*record));
	if (record == NULL) {
		drop_orphaned_frontend(manager, job->frontend);
		reply_failure(job->call, SYSCALL_STATUS_FAILED);
		return;
	}

	record->references = 1u;
	record->frontend = job->frontend;
	record->info.environment = manager->environment;
	record->info.uid = job->uid;

	syscall_status_t status = session_credentials_verify(
			manager->credentials, record->frontend, job->uid, job->caller, SESSION_FRONTEND_OPEN);
	if (status != SYSCALL_STATUS_OK) goto failed;

	status = create_context(manager, record, job->uid);
	if (status != SYSCALL_STATUS_OK) goto failed;

	status = create_domain(manager, record);
	if (status != SYSCALL_STATUS_OK) goto failed;

	struct session_open_response response = {0};
	status = publish_session(manager, record, job->caller, &response);
	if (status != SYSCALL_STATUS_OK) goto failed;

	bool replied = false;
	status = commit_session(manager, record, job->call, &response, &replied);
	if (status == SYSCALL_STATUS_OK) return;

	(void)cleanup_record(manager, record);
	if (!replied) reply_failure(job->call, status);
	return;

failed:
	(void)cleanup_record(manager, record);
	reply_failure(job->call, status);
}

static void authenticate(const struct session_worker_job* job) {
	struct session_manager* manager = job->manager;
	struct session_record* record = find_caller_session(manager, job->caller);
	if (record == NULL) {
		reply_failure(job->call, SYSCALL_STATUS_DENIED);
		return;
	}

	state_lock(manager);
	bool active = !record->closing && capability_live(record->guard) && capability_live(record->frontend);
	state_unlock(manager);

	syscall_status_t status = SYSCALL_STATUS_DENIED;
	if (active)
		status = session_credentials_verify(
				manager->credentials, record->frontend, job->uid, job->caller, SESSION_FRONTEND_AUTHENTICATE);

	state_lock(manager);
	if (record->closing || !capability_live(record->guard) || !capability_live(record->frontend))
		status = SYSCALL_STATUS_DENIED;
	(void)channel_reply(job->call, NULL, 0u, reply_status(status));
	state_unlock(manager);
	release_record(manager, record);
}

static void session_worker(const struct session_worker_job* job) {
	struct session_manager* manager = job->manager;
	if (job->kind == SESSION_WORKER_OPEN) open_session(job);
	else authenticate(job);

	collect_revoked_sessions(manager);
	state_lock(manager);
	if (job->kind == SESSION_WORKER_OPEN) manager->pending_opens--;
	manager->workers--;
	state_unlock(manager);
	thread_exit(0u);
}

static void start_worker(struct session_manager* manager, const struct cap_request* call, identity_uid_t uid,
		cap_id_t frontend, enum session_worker_kind kind, process_id_t requester) {
	bool opening = kind == SESSION_WORKER_OPEN;
	struct session_worker_job job = {
		.manager = manager,
		.call = call->call_id,
		.caller = requester,
		.uid = uid,
		.frontend = frontend,
		.kind = kind,
	};

	state_lock(manager);
	bool duplicate_frontend = opening && find_frontend(manager, frontend) != NULL;
	bool claimed = opening && !duplicate_frontend && claim_frontend(manager, frontend);
	bool admitted = !manager->shutting_down && manager->workers < SESSION_MAX_WORKERS &&
	                (!opening || (claimed && manager->session_count + manager->pending_opens + manager->cleanup_count <
													 SESSION_MAX_SESSIONS));
	if (admitted) {
		manager->workers++;
		if (opening) manager->pending_opens++;
	}
	state_unlock(manager);

	if (!admitted) {
		if (claimed) drop_orphaned_frontend(manager, frontend);
		else if (opening && !duplicate_frontend) (void)cap_drop(frontend);
		reply_failure(call->call_id, SYSCALL_STATUS_UNAVAILABLE);
		return;
	}

	if (process_spawn_detached_thread(manager->self, (uintptr_t)session_worker, &job, sizeof(job), NULL, 0u) ==
			SYSCALL_STATUS_OK)
		return;

	state_lock(manager);
	manager->workers--;
	if (opening) manager->pending_opens--;
	state_unlock(manager);
	if (opening) drop_orphaned_frontend(manager, frontend);
	reply_failure(call->call_id, SYSCALL_STATUS_FAILED);
}

static void dispatch_open(struct session_manager* manager, const struct cap_request* call, const void* data) {
	struct session_open_request request;
	if (!require(call, CAP_EXEC, sizeof(request), sizeof(struct session_open_response))) return;
	memcpy(&request, data, sizeof(request));

	bool valid = false;
	if (request.uid == IDENTITY_ID_INVALID || request.frontend == CAP_ID_INVALID ||
			process_validate_delegated_capability(
					manager->self, request.frontend, SESSION_FRONTEND_RIGHTS, call->caller, CAP_ID_INVALID, &valid) !=
					SYSCALL_STATUS_OK ||
			!valid) {
		reply_failure(call->call_id, SYSCALL_STATUS_DENIED);
		return;
	}

	start_worker(manager, call, request.uid, request.frontend, SESSION_WORKER_OPEN, call->caller);
}

static void dispatch_authenticate(struct session_manager* manager, const struct cap_request* call, const void* data) {
	struct session_authenticate_request request;
	if (!require(call, CAP_MANAGE, sizeof(request), 0u)) return;
	memcpy(&request, data, sizeof(request));

	if (call->caller != manager->identity_manager_pid) {
		reply_failure(call->call_id, SYSCALL_STATUS_DENIED);
		return;
	}
	if (request.uid == IDENTITY_ID_INVALID || request.requester == PROCESS_PID_INVALID) {
		reply_failure(call->call_id, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
	start_worker(manager, call, request.uid, CAP_ID_INVALID, SESSION_WORKER_AUTHENTICATE, request.requester);
}

static void dispatch_list(struct session_manager* manager, const struct cap_request* call, const void* data) {
	struct session_list_request request;
	if (!require(call, CAP_READ, sizeof(request), 0u)) return;
	memcpy(&request, data, sizeof(request));

	if (request.capacity > CAP_MAX_RESPONSE_SIZE / sizeof(struct session_info) ||
			request.capacity > call->response_capacity / sizeof(struct session_info)) {
		reply_failure(call->call_id, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	struct session_info result[CAP_MAX_RESPONSE_SIZE / sizeof(struct session_info)];
	size_t skipped = 0u;
	size_t count = 0u;
	state_lock(manager);
	for (struct session_record* record = manager->sessions; record != NULL && count < request.capacity;
			record = record->next) {
		if (!capability_live(record->guard)) continue;
		if (skipped++ < request.offset) continue;
		result[count++] = record->info;
	}
	state_unlock(manager);

	(void)channel_reply(call->call_id, count != 0u ? result : NULL, count * sizeof(*result), SYSCALL_STATUS_OK);
}

static void dispatch_session(
		struct session_manager* manager, const struct cap_request* call, const struct session_request_header* header) {
	if (header->op != SESSION_OP_GET_INFO && header->op != SESSION_OP_CLOSE) {
		reply_failure(call->call_id, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	bool get_info = header->op == SESSION_OP_GET_INFO;
	if (!require(call, get_info ? CAP_READ : CAP_DESTROY, sizeof(*header), get_info ? sizeof(struct session_info) : 0u))
		return;

	state_lock(manager);
	struct session_record* record = manager->sessions;
	while (record != NULL && record->info.id != call->object_id) record = record->next;
	if (record == NULL || !capability_live(record->guard)) {
		state_unlock(manager);
		collect_revoked_sessions(manager);
		reply_failure(call->call_id, SYSCALL_STATUS_UNAVAILABLE);
		return;
	}

	if (get_info) {
		struct session_info info = record->info;
		state_unlock(manager);
		(void)channel_reply(call->call_id, &info, sizeof(info), SYSCALL_STATUS_OK);
		return;
	}

	record = detach_session(manager, call->object_id);
	state_unlock(manager);
	bool complete = cleanup_record(manager, record);
	(void)channel_reply(call->call_id, NULL, 0u, complete ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED);
}

void session_manager_dispatch(struct session_manager* manager, const struct cap_request* call, const void* data) {
	if (manager == NULL || call == NULL) return;
	if (data == NULL || call->request_size < sizeof(struct session_request_header) ||
			call->request_size > CAP_MAX_REQUEST_SIZE || call->response_capacity > CAP_MAX_RESPONSE_SIZE ||
			call->caller == PROCESS_PID_INVALID || call->cap_id == CAP_ID_INVALID) {
		reply_failure(call->call_id, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}

	retry_cleanup(manager);
	collect_revoked_sessions(manager);
	schedule_cleanup(manager);

	struct session_request_header header;
	memcpy(&header, data, sizeof(header));
	if (call->object_id != SESSION_MANAGER_OBJECT_ID) {
		dispatch_session(manager, call, &header);
		return;
	}

	switch (header.op) {
	case SESSION_MANAGER_OP_OPEN:
		dispatch_open(manager, call, data);
		return;
	case SESSION_MANAGER_OP_LIST_SESSIONS:
		dispatch_list(manager, call, data);
		return;
	case SESSION_MANAGER_OP_AUTHENTICATE:
		dispatch_authenticate(manager, call, data);
		return;
	default:
		reply_failure(call->call_id, SYSCALL_STATUS_BAD_ARGUMENT);
		return;
	}
}

void session_manager_handle_event(struct session_manager* manager, const struct channel_event* event) {
	if (manager == NULL || event == NULL || event->type != CHANNEL_EVENT_CAP_ZERO_GRANTS || event->reserved != 0u)
		return;

	retry_cleanup(manager);
	collect_revoked_sessions(manager);
	schedule_cleanup(manager);
}

bool session_manager_valid_domain(
		const struct environment_info* environment, const struct process_domain_info* domain) {
	return environment != NULL && domain != NULL && environment->id != ENVIRONMENT_ID_INVALID &&
	       environment->domain_id != PROCESS_DOMAIN_ID_INVALID && domain->id != PROCESS_DOMAIN_ID_INVALID &&
	       domain->id != environment->domain_id && domain->parent_id == environment->domain_id &&
	       domain->state == PROCESS_DOMAIN_ACTIVE;
}

syscall_status_t session_manager_initialize(struct session_manager* manager, channel_id_t endpoint, process_id_t pid,
		cap_id_t self, process_id_t context_pid, process_id_t identity_pid, cap_id_t environment_cap,
		cap_id_t domain_cap, cap_id_t binder, environment_id_t environment, struct session_credentials* credentials,
		process_id_t bootstrap, cap_id_t* out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = CAP_ID_INVALID;
	if (manager == NULL || endpoint == CHANNEL_ID_INVALID || pid == PROCESS_PID_INVALID || self == CAP_ID_INVALID ||
			context_pid == PROCESS_PID_INVALID || identity_pid == PROCESS_PID_INVALID ||
			environment_cap == CAP_ID_INVALID || domain_cap == CAP_ID_INVALID || binder == CAP_ID_INVALID ||
			environment == ENVIRONMENT_ID_INVALID || credentials == NULL || bootstrap == PROCESS_PID_INVALID)
		return SYSCALL_STATUS_BAD_ARGUMENT;

	*manager = (struct session_manager){
		.endpoint = endpoint,
		.pid = pid,
		.self = self,
		.context_provider_pid = context_pid,
		.identity_manager_pid = identity_pid,
		.environment_cap = environment_cap,
		.domain_cap = domain_cap,
		.identity_binder = binder,
		.environment = environment,
		.credentials = credentials,
		.next_object = SESSION_MANAGER_OBJECT_ID + 1u,
	};
	return cap_publish(
			endpoint, SESSION_MANAGER_OBJECT_ID, bootstrap, SESSION_MANAGER_FULL_RIGHTS, CAP_ID_INVALID, out);
}

void session_manager_destroy(struct session_manager* manager) {
	if (manager == NULL || manager->endpoint == CHANNEL_ID_INVALID) return;

	state_lock(manager);
	manager->shutting_down = true;
	state_unlock(manager);

	for (;;) {
		state_lock(manager);
		struct session_record* record = manager->sessions;
		if (record != NULL) record = detach_session(manager, record->info.id);
		state_unlock(manager);
		if (record == NULL) break;
		(void)cleanup_record(manager, record);
	}

	retry_cleanup(manager);
	(void)cap_unpublish(manager->endpoint, SESSION_MANAGER_OBJECT_ID);
}
