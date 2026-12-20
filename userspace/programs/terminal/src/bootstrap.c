#include "bootstrap.h"

#include <base/signal.h>

#include <system/capability.h>
#include <system/signal.h>

#include <terminal/startup.h>

bool terminal_publish_ready(
		channel_id_t endpoint, process_id_t self, process_id_t init, cap_id_t ready, cap_id_t* out_service) {
	cap_id_t service = CAP_ID_INVALID;
	cap_id_t delegated = CAP_ID_INVALID;
	struct signal_send_response response;

	if (out_service == NULL || endpoint == CHANNEL_ID_INVALID || self == PROCESS_PID_INVALID ||
			init == PROCESS_PID_INVALID || ready == CAP_ID_INVALID)
		return false;
	*out_service = CAP_ID_INVALID;
	if (cap_publish(endpoint, TERMINAL_SERVICE_OBJECT_ID, self, TERMINAL_BOOTSTRAP_RIGHTS, CAP_ID_INVALID, &service) !=
			SYSCALL_STATUS_OK)
		return false;
	if (cap_delegate(service, init, TERMINAL_BOOTSTRAP_RIGHTS, &delegated) != SYSCALL_STATUS_OK) goto failed;
	if (signal_send(ready, delegated, 0u, 0u, 0u, SIGNAL_SEND_FLAG_NONE, &response) != SYSCALL_STATUS_OK) goto failed;
	*out_service = service;
	return true;

failed:
	if (delegated != CAP_ID_INVALID) (void)cap_revoke(delegated, 0u);
	(void)cap_unpublish(endpoint, TERMINAL_SERVICE_OBJECT_ID);
	(void)cap_drop(service);
	return false;
}
