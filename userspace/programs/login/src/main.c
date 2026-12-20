#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <base/startup.h>

#include <protocol/filesystem.h>
#include <protocol/login.h>
#include <protocol/vfs.h>
#include <system/capability.h>
#include <system/channel.h>
#include <system/display.h>
#include <system/process.h>
#include <system/signal.h>
#include <system/thread.h>
#include <system/time.h>
#include <runtime/identity_manager.h>
#include <runtime/program.h>
#include <runtime/registry.h>
#include <runtime/session_manager.h>
#include <runtime/tty_session.h>
#include <runtime/vfs.h>

#include "auth.h"
#include "frontend.h"
#include "tty.h"

#define LOGIN_LOADER "elf64"
#define LOGIN_SHELL_PATH "/bin/shell.elf"

struct frontend_worker {
	struct login_frontend* frontend;
	channel_id_t endpoint;
	cap_id_t activity;
	cap_id_t self;
};

static void frontend_worker(const struct frontend_worker* worker) {
	uint8_t data[CAP_MAX_REQUEST_SIZE];
	for (;;) {
		bool received;
		do {
			struct cap_request call;
			if (channel_recv(worker->endpoint, &call, data, sizeof(data), &received) != SYSCALL_STATUS_OK) goto failed;
			if (received) login_frontend_dispatch(worker->frontend, &call, data);
		} while (received);

		do {
			struct channel_event event;
			if (channel_event_recv(worker->endpoint, &event, &received) != SYSCALL_STATUS_OK) goto failed;
		} while (received);

		struct signal_message message;
		if (signal_wait(worker->activity, &message) != SYSCALL_STATUS_OK) goto failed;
	}

failed:
	(void)process_kill(worker->self, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
	thread_exit(1u);
}

static bool parse_pid(const char* text, process_id_t* out) {
	if (text == NULL || *text == '\0' || *text == '-') return false;

	char* end;
	errno = 0;
	unsigned long long value = strtoull(text, &end, 10);
	*out = (process_id_t)value;

	return errno == 0 && end != text && *end == '\0' && *out != PROCESS_PID_INVALID &&
	       (unsigned long long)*out == value;
}

static bool wait_process(cap_id_t process) {
	for (;;) {
		syscall_status_t status = process_wait(process, NULL);
		if (status == SYSCALL_STATUS_OK) return true;
		if (status != SYSCALL_STATUS_FAILED || sleep_ms(50u) != SYSCALL_STATUS_OK) return false;
	}
}

static bool run_shell(const struct session_open_response* session, cap_id_t tty) {
	const struct registry_protocol_query query = {
		.namespace_path = VFS_NAMESPACE, .protocol = VFS_PROTOCOL_NAME, .major = 1u, .minor = 0u
	};
	struct registry_service_handle vfs = {.capability = CAP_ID_INVALID};
	struct filesystem_node_handle executable = {.capability = CAP_ID_INVALID};
	struct program_load_result loaded = {.load_cap = CAP_ID_INVALID, .process_id = PROCESS_PID_INVALID};
	struct program_run_result running = {.process_cap = CAP_ID_INVALID, .thread_cap = CAP_ID_INVALID};
	bool success = false;

	struct registry_call_result acquired = registry_acquire(&query, VFS_SERVICE_NAME, &vfs);
	if (acquired.transport_status != SYSCALL_STATUS_OK || acquired.status != REGISTRY_STATUS_OK) goto done;

	struct filesystem_call_result opened = vfs_open(
			vfs.capability, LOGIN_SHELL_PATH, sizeof(LOGIN_SHELL_PATH) - 1u, CAP_READ | CAP_DELEGATE, &executable);
	if (opened.transport_status != SYSCALL_STATUS_OK || opened.status != FILESYSTEM_STATUS_OK ||
			executable.info.type != FILESYSTEM_NODE_FILE || executable.capability == CAP_ID_INVALID)
		goto done;

	if (program_load_in_domain_with_context(LOGIN_LOADER,
				session->domain,
				session->context,
				executable.capability,
				"shell.elf",
				sizeof("shell.elf") - 1u,
				&loaded) != SYSCALL_STATUS_OK)
		goto done;

	struct program_capability_argument caps[PROCESS_STARTUP_CAP_COUNT] = {0};
	caps[PROCESS_STARTUP_CAP_STDIN] =
			(struct program_capability_argument){.capability = tty, .rights = TTY_SESSION_CONTROL_RIGHTS};
	caps[PROCESS_STARTUP_CAP_STDOUT] =
			(struct program_capability_argument){.capability = tty, .rights = CAP_CALL | CAP_WRITE | CAP_DELEGATE};
	caps[PROCESS_STARTUP_CAP_STDERR] = caps[PROCESS_STARTUP_CAP_STDOUT];
	if (program_run(&loaded, 0u, NULL, PROCESS_STARTUP_CAP_COUNT, caps, &running) != SYSCALL_STATUS_OK) goto done;

	loaded.load_cap = CAP_ID_INVALID;

	if (cap_drop(running.thread_cap) != SYSCALL_STATUS_OK) goto done;
	running.thread_cap = CAP_ID_INVALID;

	if (process_set_guardian(running.process_cap) != SYSCALL_STATUS_OK || !wait_process(running.process_cap)) goto done;
	running.process_cap = CAP_ID_INVALID;
	success = true;

done:
	if (running.thread_cap != CAP_ID_INVALID) (void)cap_drop(running.thread_cap);
	if (running.process_cap != CAP_ID_INVALID) {
		(void)process_kill(running.process_cap, PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED);
		(void)wait_process(running.process_cap);
	}
	if (loaded.load_cap != CAP_ID_INVALID) (void)program_cancel(loaded.load_cap);
	if (executable.capability != CAP_ID_INVALID) (void)cap_drop(executable.capability);
	if (vfs.capability != CAP_ID_INVALID) (void)cap_drop(vfs.capability);
	return success;
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	process_id_t manager_pid;
	if (argc != 1 || argv == NULL || !parse_pid(argv[0], &manager_pid) || capv == NULL ||
			capc != LOGIN_STARTUP_CAPABILITY_COUNT)
		return 1;

	for (size_t i = 0u; i < capc; i++)
		if (capv[i] == CAP_ID_INVALID) return 1;

	static struct login_frontend frontend;
	static struct frontend_worker worker;
	struct self_info self = {0};
	struct tty_session_get_info_response tty_info;
	cap_id_t tty = CAP_ID_INVALID, activity = CAP_ID_INVALID, frontend_cap = CAP_ID_INVALID;
	channel_id_t endpoint = CHANNEL_ID_INVALID;
	struct session_open_response session = {0};
	bool rejected = false;
	int result = 1;

	display_get_standard_streams(&tty, NULL, NULL);
	if (tty == CAP_ID_INVALID || process_self_info(&self) != SYSCALL_STATUS_OK || self.pid == PROCESS_PID_INVALID ||
			self.self_cap == CAP_ID_INVALID ||
			tty_session_get_info(capv[LOGIN_STARTUP_TTY_OWNER], &tty_info) != SYSCALL_STATUS_OK ||
			tty_info.session_pid == PROCESS_PID_INVALID)
		goto done;

	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);

	self.address_space_cap = self.main_thread_cap = self.domain_cap = CAP_ID_INVALID;
	frontend = (struct login_frontend){
		.tty = {.owner = capv[LOGIN_STARTUP_TTY_OWNER], .tty_pid = tty_info.session_pid},
		.manager_pid = manager_pid,
		.login_pid = self.pid,
		.opening_uid = IDENTITY_ID_INVALID,
	};

	if (channel_create(&endpoint, &activity) != SYSCALL_STATUS_OK || cap_publish(endpoint,
																			 LOGIN_FRONTEND_OBJECT_ID,
																			 self.pid,
																			 CAP_CALL | CAP_DELEGATE,
																			 CAP_ID_INVALID,
																			 &frontend_cap) != SYSCALL_STATUS_OK)
		goto done;

	worker = (struct frontend_worker){
		.frontend = &frontend, .endpoint = endpoint, .activity = activity, .self = self.self_cap
	};
	if (process_spawn_detached_thread(self.self_cap, (uintptr_t)frontend_worker, &worker, sizeof(worker), NULL, 0u) !=
			SYSCALL_STATUS_OK)
		goto done;

	for (;;) {
		syscall_status_t status = login_attempt(&frontend,
				capv[LOGIN_STARTUP_IDENTITY_MANAGER],
				capv[LOGIN_STARTUP_SESSION_MANAGER],
				frontend_cap,
				rejected,
				&session);
		if (status == SYSCALL_STATUS_DENIED || status == SYSCALL_STATUS_UNAVAILABLE) {
			rejected = true;
			continue;
		}
		if (status != SYSCALL_STATUS_OK) goto done;

		result = run_shell(&session, tty) ? 0 : 1;
		break;
	}

done:
	if (session.session != CAP_ID_INVALID && session_close(session.session) != SYSCALL_STATUS_OK) result = 1;
	if (session.context != CAP_ID_INVALID) (void)cap_drop(session.context);
	if (session.domain != CAP_ID_INVALID) (void)cap_drop(session.domain);
	if (frontend_cap != CAP_ID_INVALID) (void)cap_drop(frontend_cap);
	if (endpoint != CHANNEL_ID_INVALID) (void)channel_destroy(endpoint);
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	return result;
}
