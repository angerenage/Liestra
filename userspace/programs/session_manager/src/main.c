#include <errno.h>
#include <stdlib.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/process_domain.h>
#include <system/signal.h>
#include <runtime/context_manager.h>
#include <runtime/identity_manager.h>
#include <runtime/registry_publication.h>

#include "server.h"

static bool parse_pid(const char* text, process_id_t* out) {
	if (text == NULL || *text == '\0' || *text == '-') return false;

	char* end;
	errno = 0;
	unsigned long long value = strtoull(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0' || value == PROCESS_PID_INVALID) return false;

	*out = (process_id_t)value;
	return (unsigned long long)*out == value;
}

static bool valid_bootstrap_grant(
		cap_id_t self, cap_id_t capability, cap_rights_t rights, process_id_t bootstrap, cap_id_t provider) {
	bool valid = false;
	syscall_status_t status =
			process_validate_delegated_capability(self, capability, rights, bootstrap, provider, &valid);
	return status == SYSCALL_STATUS_OK && valid;
}

static bool advertise(struct session_manager* manager) {
	const struct registry_service_selector selector = {
		.namespace_path = SESSION_MANAGER_NAMESPACE,
		.protocol = SESSION_MANAGER_PROTOCOL_NAME,
		.major = 1u,
		.minor = 0u,
		.service = SESSION_MANAGER_SERVICE_NAME,
	};

	cap_id_t service = CAP_ID_INVALID;
	if (cap_publish(manager->endpoint,
				SESSION_MANAGER_OBJECT_ID,
				manager->pid,
				SESSION_MANAGER_CLIENT_RIGHTS,
				CAP_ID_INVALID,
				&service) != SYSCALL_STATUS_OK)
		return false;

	struct registry_call_result result = registry_advertise(&selector, service, SESSION_MANAGER_CLIENT_RIGHTS);
	if (result.status != REGISTRY_STATUS_OK || result.transport_status != SYSCALL_STATUS_OK) {
		(void)cap_revoke(service, 0u);
		return false;
	}
	return cap_drop(service) == SYSCALL_STATUS_OK;
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	process_id_t bootstrap;
	process_id_t context_pid;
	if (argc != 3 || argv == NULL || !parse_pid(argv[0], &bootstrap) || !parse_pid(argv[1], &context_pid) ||
			capc != SESSION_STARTUP_CAPABILITY_COUNT || capv == NULL)
		return 1;

	for (size_t i = 0u; i < capc; i++)
		if (capv[i] == CAP_ID_INVALID) return 1;

	/* Detached workers may still be unwinding when the dispatcher exits. */
	static struct session_manager manager;
	static uint8_t buffer[CAP_MAX_REQUEST_SIZE];
	struct self_info self = {0};
	struct session_credentials* credentials = NULL;
	cap_id_t provider = capv[SESSION_STARTUP_CONTEXT_PROVIDER];
	cap_id_t environment = capv[SESSION_STARTUP_ENVIRONMENT];
	cap_id_t domain = capv[SESSION_STARTUP_SESSIONS_DOMAIN];
	cap_id_t binder = capv[SESSION_STARTUP_IDENTITY_BINDER];
	cap_id_t ready = capv[SESSION_STARTUP_READY];
	cap_id_t activity = CAP_ID_INVALID;
	cap_id_t manager_grant = CAP_ID_INVALID;
	channel_id_t endpoint = CHANNEL_ID_INVALID;

	if (process_self_info(&self) != SYSCALL_STATUS_OK) goto done;
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);

	if (!valid_bootstrap_grant(self.self_cap, provider, CAP_CALL, bootstrap, CAP_ID_INVALID) ||
			!valid_bootstrap_grant(
					self.self_cap, environment, SESSION_STARTUP_ENVIRONMENT_RIGHTS, bootstrap, provider) ||
			!valid_bootstrap_grant(self.self_cap, domain, SESSION_STARTUP_DOMAIN_RIGHTS, bootstrap, CAP_ID_INVALID) ||
			!valid_bootstrap_grant(self.self_cap, binder, IDENTITY_BINDER_RIGHTS, bootstrap, CAP_ID_INVALID) ||
			!valid_bootstrap_grant(self.self_cap, ready, CAP_SIGNAL, bootstrap, CAP_ID_INVALID))
		goto done;

	struct environment_info environment_info;
	struct process_domain_info domain_info;
	struct identity_namespace_info identity_info;
	if (environment_get_info(environment, &environment_info) != SYSCALL_STATUS_OK ||
			process_domain_get_info(domain, &domain_info) != SYSCALL_STATUS_OK ||
			!session_manager_valid_domain(&environment_info, &domain_info) ||
			identity_get_info(binder, &identity_info) != SYSCALL_STATUS_OK ||
			identity_info.environment != environment_info.id || identity_info.manager_pid == PROCESS_PID_INVALID)
		goto done;

	if (session_credentials_load(argv[2], &credentials) != SYSCALL_STATUS_OK) goto done;
	if (channel_create(&endpoint, &activity) != SYSCALL_STATUS_OK) goto done;

	if (session_manager_initialize(&manager,
				endpoint,
				self.pid,
				self.self_cap,
				context_pid,
				identity_info.manager_pid,
				environment,
				domain,
				binder,
				environment_info.id,
				credentials,
				bootstrap,
				&manager_grant) != SYSCALL_STATUS_OK)
		goto done;
	if (session_manager_start_monitor(&manager) != SYSCALL_STATUS_OK || !advertise(&manager)) goto done;

	struct signal_send_response response;
	if (signal_send(ready, manager_grant, environment_info.id, 0u, 0u, SIGNAL_SEND_FLAG_NONE, &response) !=
			SYSCALL_STATUS_OK)
		goto done;
	(void)cap_drop(ready);
	ready = CAP_ID_INVALID;

	for (;;) {
		bool received;
		do {
			struct cap_request call;
			if (channel_recv(endpoint, &call, buffer, sizeof(buffer), &received) != SYSCALL_STATUS_OK) goto done;
			if (received) session_manager_dispatch(&manager, &call, buffer);
		} while (received);

		do {
			struct channel_event event;
			if (channel_event_recv(endpoint, &event, &received) != SYSCALL_STATUS_OK) goto done;
			if (received) session_manager_handle_event(&manager, &event);
		} while (received);

		struct signal_message message;
		if (signal_wait(activity, &message) != SYSCALL_STATUS_OK) goto done;
	}

done:
	session_manager_destroy(&manager);
	if (ready != CAP_ID_INVALID) {
		struct signal_send_response failure;
		(void)signal_send(ready, CAP_ID_INVALID, ENVIRONMENT_ID_INVALID, 0u, 0u, SIGNAL_SEND_FLAG_NONE, &failure);
		(void)cap_drop(ready);
	}
	if (endpoint != CHANNEL_ID_INVALID) (void)channel_destroy(endpoint);
	if (activity != CAP_ID_INVALID) (void)cap_drop(activity);
	(void)cap_drop(provider);
	return 1;
}
