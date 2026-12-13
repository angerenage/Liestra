#include <pthread.h>

#include <core/process.h>
#include <core/process_domain.h>

#include "test_support.h"

struct target_destroy_race {
	struct process* process;
	bool destroyed;
};

static process_id_t blocking_cleanup_target = PROCESS_PID_INVALID;
static bool blocking_cleanup_entered;
static bool blocking_cleanup_release;

static syscall_result_t target_lifetime_handler(const struct cap_request* request) {
	(void)request;
	return syscall_result_ok(0u);
}

static bool blocking_process_cleanup(uint64_t object_id, process_id_t process) {
	(void)object_id;
	if (process != blocking_cleanup_target) return false;
	__atomic_store_n(&blocking_cleanup_entered, true, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&blocking_cleanup_release, __ATOMIC_ACQUIRE)) {
	}
	return false;
}

static void* destroy_target_worker(void* argument) {
	struct target_destroy_race* race = argument;
	race->destroyed = process_destroy(race->process);
	return NULL;
}

Test(capability, grant_target_requires_a_live_process) {
	struct cap_object* object;
	cap_object_id_t object_id;

	cap_test_setup();
	object_id = cap_object_create(0x400u, NULL, NULL);
	object = cap_object_acquire(object_id);
	cr_assert_not_null(object);

	cr_assert_eq(cap_create(object_id, PROCESS_PID_INVALID, CAP_READ, NULL), CAP_ID_INVALID);
	cr_assert_eq(cap_create(object_id, (process_id_t)0x100000u, CAP_READ, NULL), CAP_ID_INVALID);
	cr_assert_eq(cap_object_grant_count(object), 0u);

	cr_assert(cap_object_destroy(object));
	cap_object_release(object);
}

Test(capability, grant_target_accepts_new_process_and_rejects_terminated_process) {
	struct cap_object* object;
	struct process* target = NULL;
	cap_object_id_t object_id;
	cap_id_t grant;
	process_id_t pid;

	cap_test_setup();
	cr_assert_eq(process_create(&target, NULL, process_domain_root()), PROCESS_OK);
	cr_assert_not_null(target);
	pid = process_pid(target);
	object_id = cap_object_create(0x401u, NULL, NULL);
	object = cap_object_acquire(object_id);
	cr_assert_not_null(object);

	grant = cap_create(object_id, pid, CAP_READ, NULL);
	cr_assert_neq(grant, CAP_ID_INVALID, "NEW processes must accept capability grants");
	cr_assert(cap_destroy_by_id(grant));
	cr_assert_eq(cap_object_grant_count(object), 0u);

	cr_assert(process_terminate(target, PROCESS_EXIT_SYSTEM_UNKNOWN));
	cr_assert_eq(process_get_state(target), PROCESS_STATE_ZOMBIE);
	cr_assert_eq(cap_create(object_id, pid, CAP_READ, NULL), CAP_ID_INVALID);
	cr_assert_eq(cap_object_grant_count(object), 0u);

	cr_assert(process_destroy(target));
	cr_assert(cap_object_destroy(object));
	cap_object_release(object);
}

Test(capability, grant_target_is_closed_before_destroy_cleanup) {
	struct target_destroy_race race = {0};
	struct cap_object* grant_object;
	struct process* target = NULL;
	struct process* held;
	cap_object_id_t cleanup_object_id;
	cap_object_id_t grant_object_id;
	process_id_t pid;
	pthread_t destroy_thread;

	cap_test_setup();
	cr_assert_eq(process_create(&target, NULL, process_domain_root()), PROCESS_OK);
	cr_assert_not_null(target);
	pid = process_pid(target);

	cleanup_object_id =
			cap_object_create_kernel_managed(0x402u, target_lifetime_handler, blocking_process_cleanup, NULL, NULL);
	cr_assert_neq(cleanup_object_id, CAP_OBJECT_ID_INVALID);
	grant_object_id = cap_object_create(0x403u, NULL, NULL);
	grant_object = cap_object_acquire(grant_object_id);
	cr_assert_not_null(grant_object);

	blocking_cleanup_target = pid;
	__atomic_store_n(&blocking_cleanup_entered, false, __ATOMIC_RELEASE);
	__atomic_store_n(&blocking_cleanup_release, false, __ATOMIC_RELEASE);
	race.process = target;
	cr_assert_eq(pthread_create(&destroy_thread, NULL, destroy_target_worker, &race), 0);
	while (!__atomic_load_n(&blocking_cleanup_entered, __ATOMIC_ACQUIRE)) {
	}

	held = process_acquire(pid);
	cr_assert_eq(held, target, "target must still be present while process cleanup is blocked");
	cr_assert_eq(process_get_state(held),
			PROCESS_STATE_EXITING,
			"direct destruction must close capability admission through process state");
	process_release(held);
	cr_assert_eq(cap_create(grant_object_id, pid, CAP_READ, NULL),
			CAP_ID_INVALID,
			"grant admission must close before process cleanup starts");
	cr_assert_eq(cap_object_grant_count(grant_object), 0u);
	cr_assert(!process_destroy(target), "a second destroy must not race the active teardown");

	__atomic_store_n(&blocking_cleanup_release, true, __ATOMIC_RELEASE);
	cr_assert_eq(pthread_join(destroy_thread, NULL), 0);
	cr_assert(race.destroyed);
	cr_assert_null(process_acquire(pid));

	blocking_cleanup_target = PROCESS_PID_INVALID;
	cr_assert(cap_object_destroy_with_id(cleanup_object_id));
	cr_assert(cap_object_destroy(grant_object));
	cap_object_release(grant_object);
}

Test(capability, delegation_to_closed_target_has_no_topology_or_lifecycle_side_effects) {
	struct cap_object* object;
	struct capability* source;
	struct process* target = NULL;
	cap_object_id_t object_id;
	process_id_t pid;
	size_t grants_before;

	cap_test_setup();
	cr_assert_eq(process_create(&target, NULL, process_domain_root()), PROCESS_OK);
	cr_assert_not_null(target);
	pid = process_pid(target);
	cr_assert(process_terminate(target, PROCESS_EXIT_SYSTEM_UNKNOWN));

	object_id = cap_object_create(0x404u, NULL, NULL);
	object = cap_object_acquire(object_id);
	cr_assert_not_null(object);
	source = cap_lookup(cap_create(object_id, 1u, CAP_READ | CAP_DELEGATE | CAP_DELEGATE_PEER, NULL));
	cr_assert_not_null(source);
	grants_before = cap_object_grant_count(object);

	cr_assert_eq(cap_delegate_create(source, pid, CAP_READ, false), CAP_ID_INVALID);
	cr_assert_eq(cap_delegate_create(source, pid, CAP_READ, true), CAP_ID_INVALID);
	cr_assert_null(source->first_child);
	cr_assert_eq(cap_object_grant_count(object), grants_before);

	cr_assert(process_destroy(target));
	cr_assert(cap_destroy(source));
	cr_assert(cap_object_destroy(object));
	cap_object_release(object);
}

Test(capability, process_destroy_revokes_owned_anchors_before_dropping_grants) {
	struct process* provider = NULL;
	struct process* retained;
	struct channel* channel;
	cap_object_id_t anchor_object, resource_object;
	cap_id_t source, anchor, temporary, resource, ordinary, delegated;
	process_id_t pid;
	channel_id_t endpoint;

	cap_test_setup();
	cr_assert_eq(process_create(&provider, NULL, process_domain_root()), PROCESS_OK);
	pid = process_pid(provider);
	retained = process_acquire(pid);
	cr_assert_eq(retained, provider);
	channel = channel_create(pid, false);
	cr_assert_not_null(channel);
	endpoint = channel->id;
	cr_assert(process_channel_state_add(&provider->channel_state, channel));
	anchor_object = cap_object_create(0x405u, channel, NULL);
	resource_object = cap_object_create(0x406u, NULL, NULL);
	cr_assert_neq(anchor_object, CAP_OBJECT_ID_INVALID);
	cr_assert_neq(resource_object, CAP_OBJECT_ID_INVALID);

	/* Model a source context, an Identity Manager anchor and a resource
	 * published by a different provider. */
	source = cap_create(resource_object, 1u, CAP_DERIVE, NULL);
	cr_assert_neq(source, CAP_ID_INVALID);
	anchor = cap_create(anchor_object, pid, CAP_DERIVE | CAP_DELEGATE, cap_lookup(source));
	cr_assert_neq(anchor, CAP_ID_INVALID);
	temporary = cap_delegate_create(cap_lookup(anchor), 2u, CAP_DERIVE, false);
	cr_assert_neq(temporary, CAP_ID_INVALID);
	resource = cap_create(resource_object, 3u, CAP_READ, cap_lookup(temporary));
	cr_assert_neq(resource, CAP_ID_INVALID);
	cr_assert(cap_drop(cap_lookup(temporary)));

	/* An ordinary delegation of a foreign object must still survive. */
	ordinary = cap_create(resource_object, pid, CAP_READ | CAP_DELEGATE, NULL);
	cr_assert_neq(ordinary, CAP_ID_INVALID);
	delegated = cap_delegate_create(cap_lookup(ordinary), 2u, CAP_READ, false);
	cr_assert_neq(delegated, CAP_ID_INVALID);

	cr_assert(process_destroy(provider));
	cr_assert_null(process_acquire(pid));
	cr_assert_null(channel_acquire(endpoint));
	cr_assert_null(cap_lookup(anchor));
	cr_assert_null(cap_lookup(resource), "foreign descendants of owned anchors must be revoked");
	cr_assert_null(cap_lookup(ordinary));
	cr_assert_not_null(cap_lookup(delegated), "ordinary foreign grants must still survive process exit");
	cr_assert_not_null(cap_lookup(source));
	cr_assert_eq(retained->channel_state.count, 0u, "closure must precede final process release");
	process_release(retained);
	cr_assert(cap_destroy_by_id(source));
	cr_assert(cap_destroy_by_id(delegated));
	cr_assert(cap_object_destroy_with_id(resource_object));
}

struct conditional_revoke_race {
	struct capability* anchor;
	cap_object_id_t resource_object;
	cap_id_t derived;
};

static void* conditional_revoke_derive_worker(void* argument) {
	struct conditional_revoke_race* race = argument;
	race->derived = cap_create(race->resource_object, 2u, CAP_READ, race->anchor);
	return NULL;
}

Test(capability, conditional_revocation_linearizes_against_derivation) {
	struct channel* channel;
	cap_object_id_t anchor_object, resource_object;

	cap_test_setup();
	channel = channel_create(1u, false);
	cr_assert_not_null(channel);
	anchor_object = cap_object_create(0x407u, channel, NULL);
	resource_object = cap_object_create(0x408u, NULL, NULL);
	cr_assert_neq(anchor_object, CAP_OBJECT_ID_INVALID);
	cr_assert_neq(resource_object, CAP_OBJECT_ID_INVALID);

	for (size_t i = 0u; i < 32u; i++) {
		struct conditional_revoke_race race = {.resource_object = resource_object};
		pthread_t worker;
		cap_id_t id = cap_create(anchor_object, 1u, CAP_DERIVE, NULL);
		cr_assert_neq(id, CAP_ID_INVALID);
		race.anchor = cap_acquire(id);
		cr_assert_not_null(race.anchor);
		cr_assert_eq(pthread_create(&worker, NULL, conditional_revoke_derive_worker, &race), 0);
		enum cap_result result = cap_revoke_full(1u, race.anchor, true);
		cr_assert_eq(pthread_join(worker, NULL), 0);

		if (result == CAP_OK) {
			cr_assert_eq(race.derived, CAP_ID_INVALID, "a removed anchor cannot gain descendants");
			cr_assert_null(cap_lookup(id));
		}
		else {
			cr_assert_eq(result, CAP_BUSY);
			cr_assert_neq(race.derived, CAP_ID_INVALID);
			cr_assert_not_null(cap_lookup(id));
			cr_assert_not_null(cap_lookup(race.derived));
			cr_assert(cap_destroy_by_id(race.derived));
			cr_assert_eq(cap_revoke_full(1u, race.anchor, true), CAP_OK);
		}
		cap_release(race.anchor);
	}
	cr_assert_eq(channel_destroy(channel, 1u), CHANNEL_OK);
	cr_assert(cap_object_destroy_with_id(resource_object));
}
