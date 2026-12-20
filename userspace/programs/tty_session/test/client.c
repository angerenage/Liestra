#include <string.h>

#include <system/capability.h>
#include <system/process.h>
#include <runtime/tty_session.h>

#include <criterion/criterion.h>

#define TEST_TTY_CAP 10u
#define TEST_TTY_PID 11u
#define TEST_SELF_CAP 12u
#define TEST_ADDRESS_SPACE_CAP 13u
#define TEST_MAIN_THREAD_CAP 14u
#define TEST_DOMAIN_CAP 15u
#define TEST_PROCESS_PROOF 16u
#define TEST_LEASE_CAP 17u

static const struct tty_attributes test_attributes = {
	.input_flags = TTY_INPUT_CR_TO_NL,
	.output_flags = TTY_OUTPUT_POSTPROCESS | TTY_OUTPUT_NL_TO_CRNL,
	.local_flags = TTY_LOCAL_CANONICAL | TTY_LOCAL_ECHO,
	.control = {3u, 127u, 21u, 4u, TTY_CONTROL_DISABLED},
	.minimum = 2u,
	.timeout_deciseconds = 3u,
};

static uint8_t sent_request[CAP_MAX_REQUEST_SIZE];
static size_t sent_size;
static cap_id_t called_cap;
static unsigned calls, delegates, revokes, drops;
static cap_id_t revoked_cap;
static syscall_status_t call_status = SYSCALL_STATUS_OK;
static syscall_status_t delegate_status = SYSCALL_STATUS_OK;
static bool short_response, invalid_lease;

struct registry_call_result registry_acquire(
		const struct registry_protocol_query* query, const char* service, struct registry_service_handle* out) {
	(void)query;
	(void)service;
	(void)out;
	return (struct registry_call_result){.status = REGISTRY_STATUS_NOT_FOUND, .transport_status = SYSCALL_STATUS_OK};
}

syscall_status_t cap_call(
		cap_id_t cap, const void* request, size_t size, void* response, size_t capacity, size_t* result_size) {
	cr_assert_not_null(request);
	cr_assert_leq(size, sizeof(sent_request));
	memcpy(sent_request, request, size);
	sent_size = size;
	called_cap = cap;
	calls++;
	*result_size = 0u;
	if (call_status != SYSCALL_STATUS_OK) return call_status;

	const struct tty_session_request_header* header = request;
	if (header->op == TTY_SESSION_OP_GET_ATTRIBUTES) {
		cr_assert_eq(capacity, sizeof(test_attributes));
		memcpy(response, &test_attributes, sizeof(test_attributes));
	}
	else if (header->op == TTY_SESSION_OP_ACQUIRE_EXCLUSIVE) {
		cr_assert_eq(capacity, sizeof(struct tty_session_acquire_exclusive_response));
		struct tty_session_acquire_exclusive_response value = {
			.lease = invalid_lease ? CAP_ID_INVALID : TEST_LEASE_CAP,
		};
		memcpy(response, &value, sizeof(value));
	}
	else cr_assert_eq(capacity, 0u);

	*result_size = short_response && capacity != 0u ? capacity - 1u : capacity;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_self_info(struct self_info* out) {
	*out = (struct self_info){
		.self_cap = TEST_SELF_CAP,
		.address_space_cap = TEST_ADDRESS_SPACE_CAP,
		.main_thread_cap = TEST_MAIN_THREAD_CAP,
		.domain_cap = TEST_DOMAIN_CAP,
	};
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_delegate(cap_id_t source, process_id_t target, cap_rights_t rights, cap_id_t* out) {
	cr_assert_eq(source, TEST_SELF_CAP);
	cr_assert_eq(target, TEST_TTY_PID);
	cr_assert_eq(rights, CAP_CALL | CAP_READ);
	delegates++;
	if (delegate_status != SYSCALL_STATUS_OK) return delegate_status;
	*out = TEST_PROCESS_PROOF;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_revoke(cap_id_t cap, cap_rights_t rights) {
	cr_assert_eq(rights, 0u);
	revoked_cap = cap;
	revokes++;
	return SYSCALL_STATUS_OK;
}

syscall_status_t cap_drop(cap_id_t cap) {
	cr_assert(cap == TEST_SELF_CAP || cap == TEST_ADDRESS_SPACE_CAP || cap == TEST_MAIN_THREAD_CAP ||
			  cap == TEST_DOMAIN_CAP);
	drops++;
	return SYSCALL_STATUS_OK;
}

Test(tty_client, reads_attributes_and_rejects_short_responses) {
	struct tty_attributes attributes = {0};
	cr_assert_eq(tty_session_get_attributes(TEST_TTY_CAP, &attributes), SYSCALL_STATUS_OK);
	cr_assert_eq(called_cap, TEST_TTY_CAP);
	cr_assert_eq(sent_size, sizeof(struct tty_session_get_attributes_request));
	struct tty_session_request_header header;
	memcpy(&header, sent_request, sizeof(header));
	cr_assert_eq(header.op, TTY_SESSION_OP_GET_ATTRIBUTES);
	cr_assert_eq(attributes.input_flags, test_attributes.input_flags);
	cr_assert_eq(attributes.output_flags, test_attributes.output_flags);
	cr_assert_eq(attributes.local_flags, test_attributes.local_flags);
	cr_assert_arr_eq(attributes.control, test_attributes.control, sizeof(attributes.control));
	cr_assert_eq(attributes.minimum, test_attributes.minimum);
	cr_assert_eq(attributes.timeout_deciseconds, test_attributes.timeout_deciseconds);

	short_response = true;
	cr_assert_eq(tty_session_get_attributes(TEST_TTY_CAP, &attributes), SYSCALL_STATUS_FAILED);
}

Test(tty_client, validates_and_sends_attribute_and_flush_requests) {
	cr_assert_eq(tty_session_set_attributes(TEST_TTY_CAP, (enum tty_attribute_action) - 1, &test_attributes),
			SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(tty_session_set_attributes(TEST_TTY_CAP, TTY_ATTRIBUTES_NOW, NULL), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(tty_session_flush(TEST_TTY_CAP, 0u), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(tty_session_flush(TEST_TTY_CAP, 8u), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_eq(calls, 0u);

	cr_assert_eq(tty_session_set_attributes(TEST_TTY_CAP, TTY_ATTRIBUTES_FLUSH, &test_attributes), SYSCALL_STATUS_OK);
	cr_assert_eq(sent_size, sizeof(struct tty_session_set_attributes_request));
	struct tty_session_set_attributes_request set;
	memcpy(&set, sent_request, sizeof(set));
	cr_assert_eq(set.header.op, TTY_SESSION_OP_SET_ATTRIBUTES);
	cr_assert_eq(set.action, TTY_ATTRIBUTES_FLUSH);
	cr_assert_eq(set.attributes.local_flags, test_attributes.local_flags);
	cr_assert_arr_eq(set.attributes.control, test_attributes.control, sizeof(set.attributes.control));

	cr_assert_eq(tty_session_flush(TEST_TTY_CAP, TTY_FLUSH_INPUT | TTY_FLUSH_OUTPUT), SYSCALL_STATUS_OK);
	cr_assert_eq(sent_size, sizeof(struct tty_session_flush_request));
	struct tty_session_flush_request flush;
	memcpy(&flush, sent_request, sizeof(flush));
	cr_assert_eq(flush.header.op, TTY_SESSION_OP_FLUSH);
	cr_assert_eq(flush.queues, TTY_FLUSH_INPUT | TTY_FLUSH_OUTPUT);
}

Test(tty_client, sends_copy_selection_and_lease_release_requests) {
	struct tty_session_request_header header;
	cr_assert_eq(tty_session_copy_selection(TEST_TTY_CAP), SYSCALL_STATUS_OK);
	cr_assert_eq(called_cap, TEST_TTY_CAP);
	cr_assert_eq(sent_size, sizeof(struct tty_session_copy_selection_request));
	memcpy(&header, sent_request, sizeof(header));
	cr_assert_eq(header.op, TTY_SESSION_OP_COPY_SELECTION);

	cr_assert_eq(tty_session_release_exclusive(TEST_LEASE_CAP), SYSCALL_STATUS_OK);
	cr_assert_eq(called_cap, TEST_LEASE_CAP);
	cr_assert_eq(sent_size, sizeof(struct tty_session_release_exclusive_request));
	memcpy(&header, sent_request, sizeof(header));
	cr_assert_eq(header.op, TTY_SESSION_OP_RELEASE_EXCLUSIVE);
}

Test(tty_client, transfers_a_process_proof_when_acquiring_a_lease) {
	cap_id_t lease = CAP_ID_INVALID;
	cr_assert_eq(tty_session_acquire_exclusive(TEST_TTY_CAP, TEST_TTY_PID, &lease), SYSCALL_STATUS_OK);
	cr_assert_eq(lease, TEST_LEASE_CAP);
	cr_assert_eq(called_cap, TEST_TTY_CAP);
	cr_assert_eq(sent_size, sizeof(struct tty_session_acquire_exclusive_request));
	struct tty_session_acquire_exclusive_request request;
	memcpy(&request, sent_request, sizeof(request));
	cr_assert_eq(request.header.op, TTY_SESSION_OP_ACQUIRE_EXCLUSIVE);
	cr_assert_eq(request.process_cap, TEST_PROCESS_PROOF);
	cr_assert_eq(delegates, 1u);
	cr_assert_eq(revokes, 0u);
	cr_assert_eq(drops, 4u);
}

Test(tty_client, retracts_the_process_proof_after_failed_or_invalid_replies) {
	cap_id_t lease = TEST_LEASE_CAP;
	call_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(tty_session_acquire_exclusive(TEST_TTY_CAP, TEST_TTY_PID, &lease), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(lease, CAP_ID_INVALID);
	cr_assert_eq(revoked_cap, TEST_PROCESS_PROOF);
	cr_assert_eq(revokes, 1u);

	call_status = SYSCALL_STATUS_OK;
	short_response = true;
	cr_assert_eq(tty_session_acquire_exclusive(TEST_TTY_CAP, TEST_TTY_PID, &lease), SYSCALL_STATUS_FAILED);
	cr_assert_eq(lease, CAP_ID_INVALID);
	cr_assert_eq(revokes, 2u);

	short_response = false;
	invalid_lease = true;
	cr_assert_eq(tty_session_acquire_exclusive(TEST_TTY_CAP, TEST_TTY_PID, &lease), SYSCALL_STATUS_FAILED);
	cr_assert_eq(lease, CAP_ID_INVALID);
	cr_assert_eq(revokes, 3u);
	cr_assert_eq(revoked_cap, TEST_PROCESS_PROOF);
}

Test(tty_client, does_not_call_the_server_if_delegation_fails) {
	cap_id_t lease = TEST_LEASE_CAP;
	delegate_status = SYSCALL_STATUS_DENIED;
	cr_assert_eq(tty_session_acquire_exclusive(TEST_TTY_CAP, TEST_TTY_PID, &lease), SYSCALL_STATUS_DENIED);
	cr_assert_eq(lease, CAP_ID_INVALID);
	cr_assert_eq(calls, 0u);
	cr_assert_eq(revokes, 0u);
	cr_assert_eq(drops, 4u);
}
