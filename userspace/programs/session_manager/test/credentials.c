#include "credentials.h"

#include <stdlib.h>
#include <string.h>

#include <system/capability.h>

#include <criterion/criterion.h>

#define HASH "$argon2id$v=19$m=32768,t=2,p=1$MTIzNDU2Nzg5MGFiY2RlZg$FPSOxesiOuceT8xNm8Cbr8Elr+ROZy2xpqe5JqS2efM"
#define CONFIG "format_version: 1\ncredentials:\n  - uid: 1000\n    argon2id: '" HASH "'\n"
static const char* secret = "correct horse battery staple";
static unsigned callbacks;
static bool malformed;
static syscall_status_t callback_status = SYSCALL_STATUS_OK;
static struct session_frontend_request last_request;

syscall_result_t cap_call_syscall(cap_id_t cap, const void* req, size_t size, void* out, size_t capacity) {
	cr_assert_eq(cap, 7u);
	cr_assert_eq(size, sizeof(last_request));
	cr_assert_eq(capacity, sizeof(struct session_frontend_response));
	memcpy(&last_request, req, size);
	callbacks++;
	struct session_frontend_response* response = out;
	response->length = malformed ? SESSION_PASSWORD_MAX + 1u : strlen(secret);
	if (!malformed) memcpy(response->secret, secret, response->length);
	return (syscall_result_t){.status = callback_status, .value = sizeof(*response)};
}

static struct session_credentials* parse(const char* config) {
	struct session_credentials* c = NULL;
	cr_assert_eq(session_credentials_parse((const uint8_t*)config, strlen(config), &c), SYSCALL_STATUS_OK);
	return c;
}

static void rejected(const char* config) {
	struct session_credentials* c = NULL;
	cr_assert_eq(session_credentials_parse((const uint8_t*)config, strlen(config), &c), SYSCALL_STATUS_BAD_ARGUMENT);
	cr_assert_null(c);
}

Test(session_credentials, frontend_is_called_directly_and_password_is_verified) {
	struct session_credentials* c = parse(CONFIG);
	cr_assert_eq(session_credentials_verify(c, 7u, 1000u, 42u, SESSION_FRONTEND_AUTHENTICATE), SYSCALL_STATUS_OK);
	cr_assert_eq(callbacks, 1u);
	cr_assert_eq(last_request.requester, 42u);
	cr_assert_eq(last_request.uid, 1000u);
	cr_assert_eq(last_request.purpose, SESSION_FRONTEND_AUTHENTICATE);
	secret = "wrong";
	cr_assert_eq(session_credentials_verify(c, 7u, 1000u, 42u, SESSION_FRONTEND_OPEN), SYSCALL_STATUS_DENIED);
	cr_assert_eq(session_credentials_verify(c, 7u, 99u, 42u, SESSION_FRONTEND_OPEN), SYSCALL_STATUS_DENIED);
	cr_assert_eq(callbacks, 2u);
	free(c);
}

Test(session_credentials, malformed_callback_and_cancellation_fail_closed) {
	struct session_credentials* c = parse(CONFIG);
	malformed = true;
	cr_assert_eq(session_credentials_verify(c, 7u, 1000u, 42u, SESSION_FRONTEND_OPEN), SYSCALL_STATUS_FAILED);
	callback_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(session_credentials_verify(c, 7u, 1000u, 42u, SESSION_FRONTEND_OPEN), SYSCALL_STATUS_UNAVAILABLE);
	free(c);
}

Test(session_credentials, rejects_invalid_catalogues_and_expensive_hashes) {
	rejected("format_version: 1\ncredentials: [{uid: 1, argon2id: nope}]\n");
	rejected("format_version: 1\ncredentials: [{uid: 1, argon2id: '" HASH "'}, {uid: 1, argon2id: '" HASH "'}]\n");
	rejected("format_version: 1\ncredentials: [{uid: 1, argon2id: '" HASH "', extra: 1}]\n");
	rejected("format_version: 1\ncredentials: []\n---\ncredentials: []\n");
	rejected(
			"format_version: 1\ncredentials: [{uid: 1, argon2id: "
			"'$argon2id$v=19$m=999999,t=2,p=1$MTIzNDU2Nzg5MGFiY2RlZg$FPSOxesiOuceT8xNm8Cbr8Elr+ROZy2xpqe5JqS2efM'}]\n");
	rejected("format_version: 1\ncredentials: [{uid: 1, argon2id: "
			 "'$argon2id$v=19$m=8,t=1,p=1$MTIzNDU2Nzg5MGFiY2RlZg$FPSOxesiOuceT8xNm8Cbr8Elr+ROZy2xpqe5JqS2efM'}]\n");
	struct session_credentials* c = parse("format_version: 1\ncredentials: []\n");
	cr_assert_eq(c->count, 0u);
	free(c);
}
