#include <errno.h>
#include <stdlib.h>

#include <system/capability.h>
#include <system/channel.h>
#include <system/process.h>
#include <system/signal.h>
#include <runtime/context_manager.h>
#include <runtime/registry_publication.h>

#include "configuration.h"
#include "server.h"

static bool advertise_public(struct identity_manager* manager) {
	const struct registry_service_selector selector = {
		.namespace_path = IDENTITY_MANAGER_NAMESPACE,
		.protocol = IDENTITY_MANAGER_PROTOCOL_NAME,
		.major = 1u,
		.service = IDENTITY_MANAGER_SERVICE_NAME,
	};
	cap_id_t service = CAP_ID_INVALID;
	if (cap_publish(manager->endpoint,
				IDENTITY_PUBLIC_OBJECT_ID,
				manager->pid,
				IDENTITY_PUBLIC_RIGHTS,
				CAP_ID_INVALID,
				&service) != SYSCALL_STATUS_OK)
		return false;
	struct registry_call_result result = registry_advertise(&selector, 0u, service, IDENTITY_PUBLIC_RIGHTS);
	if (result.status != REGISTRY_STATUS_OK || result.transport_status != SYSCALL_STATUS_OK) {
		(void)cap_revoke(service, 0u);
		return false;
	}
	return cap_drop(service) == SYSCALL_STATUS_OK;
}

static bool parse_pid(const char* text, process_id_t* out) {
	if (text == NULL || *text == '\0' || *text == '-') return false;
	char* end;
	errno = 0;
	unsigned long long pid = strtoull(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0' || pid == PROCESS_PID_INVALID) return false;
	*out = (process_id_t)pid;
	return (unsigned long long)*out == pid;
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	process_id_t bootstrap, provider_pid;
	if (argc != 2 || argv == NULL || !parse_pid(argv[0], &bootstrap) || !parse_pid(argv[1], &provider_pid) ||
			capc != IDENTITY_STARTUP_CAPABILITY_COUNT || capv == NULL)
		return 1;

	for (size_t i = 0u; i < capc; i++)
		if (capv[i] == CAP_ID_INVALID) return 1;

	struct identity_manager manager = {0};
	struct self_info self = {0};
	cap_id_t provider = capv[IDENTITY_STARTUP_CONTEXT_PROVIDER];
	cap_id_t environment = capv[IDENTITY_STARTUP_ENVIRONMENT];
	cap_id_t directory = capv[IDENTITY_STARTUP_CONFIGURATION_DIRECTORY];
	cap_id_t ready = capv[IDENTITY_STARTUP_READY];
	cap_id_t activity = CAP_ID_INVALID, public_cap, admin_cap, binder_cap;
	channel_id_t endpoint = CHANNEL_ID_INVALID;
	struct identity_policy* policy = NULL;
	struct environment_info info;
	bool valid = false;
	static uint8_t buffer[CAP_MAX_REQUEST_SIZE];

	if (process_self_info(&self) != SYSCALL_STATUS_OK) goto done;
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);

	if (process_validate_delegated_capability(
				self.self_cap, environment, IDENTITY_CONTEXT_PROOF_RIGHTS, bootstrap, provider, &valid) !=
					SYSCALL_STATUS_OK ||
			!valid || environment_get_info(environment, &info) != SYSCALL_STATUS_OK ||
			info.id == ENVIRONMENT_ID_INVALID)
		goto done;
	if (identity_configuration_load(directory, &policy) != SYSCALL_STATUS_OK) goto done;

	(void)cap_drop(environment);
	environment = CAP_ID_INVALID;
	if (channel_create(&endpoint, &activity) != SYSCALL_STATUS_OK) goto done;

	if (identity_manager_initialize(&manager,
				endpoint,
				self.pid,
				self.self_cap,
				provider,
				provider_pid,
				info.id,
				directory,
				policy,
				bootstrap,
				&public_cap,
				&admin_cap,
				&binder_cap) != SYSCALL_STATUS_OK)
		goto done;
	policy = NULL;
	self.self_cap = provider = directory = CAP_ID_INVALID;
	if (!advertise_public(&manager)) goto done;

	struct signal_send_response response;
	if (signal_send(ready, public_cap, admin_cap, binder_cap, info.id, SIGNAL_SEND_FLAG_NONE, &response) !=
			SYSCALL_STATUS_OK)
		goto done;
	(void)cap_drop(ready);
	ready = CAP_ID_INVALID;

	for (;;) {
		bool received;
		do {
			struct cap_request call;
			if (channel_recv(endpoint, &call, buffer, sizeof(buffer), &received) != SYSCALL_STATUS_OK) goto done;
			if (received) identity_manager_dispatch(&manager, &call, buffer);
		} while (received);

		do {
			struct channel_event event;
			if (channel_event_recv(endpoint, &event, &received) != SYSCALL_STATUS_OK) goto done;
			if (received) identity_manager_handle_event(&manager, &event);
		} while (received);

		struct signal_message message;
		if (signal_wait(activity, &message) != SYSCALL_STATUS_OK) goto done;
	}

done:
	identity_manager_destroy(&manager);
	free(policy);
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (provider != CAP_ID_INVALID) (void)cap_drop(provider);
	if (environment != CAP_ID_INVALID) (void)cap_drop(environment);
	if (directory != CAP_ID_INVALID) (void)cap_drop(directory);
	if (ready != CAP_ID_INVALID) {
		struct signal_send_response failure;
		(void)signal_send(ready,
				CAP_ID_INVALID,
				CAP_ID_INVALID,
				CAP_ID_INVALID,
				ENVIRONMENT_ID_INVALID,
				SIGNAL_SEND_FLAG_NONE,
				&failure);
		(void)cap_drop(ready);
	}
	if (endpoint != CHANNEL_ID_INVALID) (void)channel_destroy(endpoint);
	if (activity != CAP_ID_INVALID) (void)cap_drop(activity);
	return 1;
}
