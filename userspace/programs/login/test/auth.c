#include "auth.h"

#include <string.h>

#include <runtime/identity_manager.h>
#include <runtime/session_manager.h>

#include <criterion/criterion.h>

#define IDENTITIES 10u
#define MANAGER 11u
#define MANAGER_PID 12u
#define FRONTEND_CAP 13u
#define USER_UID 1000u

static struct login_frontend frontend;
static struct session_open_response session;
static const char* name;
static syscall_status_t name_status, lookup_status, open_status, password_status;
static bool manager_prompts;
static unsigned name_reads, lookups, opens, password_reads, wipes;

syscall_status_t login_tty_read_line(const struct login_tty* tty, const char* prompt, bool echo, uint8_t* buffer,
		size_t capacity, size_t* out_size) {
	cr_assert_eq(tty, &frontend.tty);
	cr_assert_str_eq(prompt, "login: ");
	cr_assert(echo);
	name_reads++;
	*out_size = strlen(name);
	cr_assert_leq(*out_size, capacity);
	memcpy(buffer, name, *out_size);
	return name_status;
}

syscall_status_t identity_find_user(cap_id_t identities, const char* entered, struct identity_user_info* out) {
	cr_assert_eq(identities, IDENTITIES);
	cr_assert_str_eq(entered, name);
	lookups++;
	if (lookup_status == SYSCALL_STATUS_OK) out->uid = USER_UID;
	return lookup_status;
}

syscall_status_t session_open(
		cap_id_t manager, process_id_t pid, identity_uid_t uid, cap_id_t cap, struct session_open_response* out) {
	cr_assert_eq(manager, MANAGER);
	cr_assert_eq(pid, MANAGER_PID);
	cr_assert_eq(uid, USER_UID);
	cr_assert_eq(cap, FRONTEND_CAP);
	cr_assert(frontend.opening);
	cr_assert_eq(frontend.opening_uid, USER_UID);
	opens++;
	if (manager_prompts) __atomic_store_n(&frontend.opening_prompted, true, __ATOMIC_RELEASE);
	if (open_status == SYSCALL_STATUS_OK)
		*out = (struct session_open_response){.session = 21u, .context = 22u, .domain = 23u};
	return open_status;
}

syscall_status_t login_tty_read_password(
		const struct login_tty* tty, uint8_t* buffer, size_t capacity, size_t* out_size) {
	cr_assert_eq(tty, &frontend.tty);
	cr_assert_geq(capacity, 6u);
	password_reads++;
	memcpy(buffer, "secret", 6u);
	*out_size = 6u;
	return password_status;
}

void login_wipe(void* data, size_t size) {
	cr_assert_geq(size, 6u);
	cr_assert_arr_eq(data, "secret", 6u);
	memset(data, 0, size);
	wipes++;
}

static void reset(void) {
	frontend = (struct login_frontend){.manager_pid = MANAGER_PID};
	session = (struct session_open_response){0};
	name = "liestra";
	name_status = lookup_status = password_status = SYSCALL_STATUS_OK;
	open_status = SYSCALL_STATUS_DENIED;
	manager_prompts = false;
	name_reads = lookups = opens = password_reads = wipes = 0u;
}

static syscall_status_t attempt(void) {
	return login_attempt(&frontend, IDENTITIES, MANAGER, FRONTEND_CAP, false, &session);
}

Test(login_auth, unknown_user_still_gets_a_password_prompt, .init = reset) {
	name = "unknown";
	lookup_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(attempt(), SYSCALL_STATUS_DENIED);
	cr_assert_eq(name_reads, 1u);
	cr_assert_eq(lookups, 1u);
	cr_assert_eq(opens, 0u);
	cr_assert_eq(password_reads, 1u);
	cr_assert_eq(wipes, 1u);
}

Test(login_auth, account_without_credentials_still_gets_a_password_prompt, .init = reset) {
	cr_assert_eq(attempt(), SYSCALL_STATUS_DENIED);
	cr_assert_eq(opens, 1u);
	cr_assert_eq(password_reads, 1u);
	cr_assert_eq(wipes, 1u);
	cr_assert_not(frontend.opening);
}

Test(login_auth, manager_prompt_is_not_repeated_and_resets_for_the_next_attempt, .init = reset) {
	manager_prompts = true;
	cr_assert_eq(attempt(), SYSCALL_STATUS_DENIED);
	cr_assert_eq(password_reads, 0u);
	manager_prompts = false;
	cr_assert_eq(attempt(), SYSCALL_STATUS_DENIED);
	cr_assert_eq(password_reads, 1u);
	cr_assert_eq(wipes, 1u);
}

Test(login_auth, rejects_a_session_without_a_frontend_prompt, .init = reset) {
	open_status = SYSCALL_STATUS_OK;
	cr_assert_eq(attempt(), SYSCALL_STATUS_FAILED);
	cr_assert_eq(password_reads, 1u);
	cr_assert_eq(session.session, 21u);
}

Test(login_auth, accepts_a_session_after_a_frontend_prompt, .init = reset) {
	manager_prompts = true;
	open_status = SYSCALL_STATUS_OK;
	cr_assert_eq(attempt(), SYSCALL_STATUS_OK);
	cr_assert_eq(password_reads, 0u);
	cr_assert_eq(session.session, 21u);
}

Test(login_auth, invalid_username_and_cancelled_password_are_cleaned_up, .init = reset) {
	name_status = SYSCALL_STATUS_DENIED;
	password_status = SYSCALL_STATUS_UNAVAILABLE;
	cr_assert_eq(attempt(), SYSCALL_STATUS_UNAVAILABLE);
	cr_assert_eq(lookups, 0u);
	cr_assert_eq(opens, 0u);
	cr_assert_eq(password_reads, 1u);
	cr_assert_eq(wipes, 1u);
}
