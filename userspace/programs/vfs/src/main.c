#include <errno.h>
#include <stdlib.h>

#include <base/cap.h>

#include <protocol/vfs.h>
#include <system/capability.h>
#include <system/process.h>
#include <system/signal.h>
#include <runtime/context_manager.h>

#include "identity.h"
#include "server.h"

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	if (argc != 2 || argv == NULL || argv[1] == NULL || argv[1][0] == '-' || capv == NULL ||
			capc != VFS_STARTUP_CAPABILITY_COUNT || capv[0] == CAP_ID_INVALID || capv[1] == CAP_ID_INVALID)
		return 1;
	char* end;
	errno = 0;
	unsigned long long value = strtoull(argv[1], &end, 10);
	process_id_t init = (process_id_t)value;
	if (errno != 0 || end == argv[1] || *end != '\0' || (unsigned long long)init != value ||
			init == PROCESS_PID_INVALID)
		return 1;
	cap_id_t context = CAP_ID_INVALID, shadow = CAP_ID_INVALID, delegated = CAP_ID_INVALID;
	if (environment_create_context(capv[VFS_STARTUP_ENVIRONMENT], "mount", CONTEXT_DEFAULT_RIGHTS, &context, &shadow) !=
					SYSCALL_STATUS_OK ||
			cap_delegate(context, init, CONTEXT_FULL_RIGHTS, &delegated) != SYSCALL_STATUS_OK)
		return 1;
	struct self_info self = {0};
	if (capv[VFS_STARTUP_IDENTITY_REQUEST] == CAP_ID_INVALID || capv[VFS_STARTUP_IDENTITY_REPLY] == CAP_ID_INVALID ||
			process_self_info(&self) != SYSCALL_STATUS_OK)
		return 1;
	if (self.address_space_cap != CAP_ID_INVALID) (void)cap_drop(self.address_space_cap);
	if (self.main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self.main_thread_cap);
	if (self.domain_cap != CAP_ID_INVALID) (void)cap_drop(self.domain_cap);
	const struct vfs_identity_arguments args = {
		.init = init,
		.context = context,
		.request = capv[VFS_STARTUP_IDENTITY_REQUEST],
		.reply = capv[VFS_STARTUP_IDENTITY_REPLY]
	};
	syscall_status_t worker = vfs_start_identity_worker(self.self_cap, &args);
	if (self.self_cap != CAP_ID_INVALID) (void)cap_drop(self.self_cap);
	if (worker != SYSCALL_STATUS_OK) return 1;
	struct signal_send_response response;
	if (signal_send(capv[VFS_STARTUP_READY], delegated, 0u, 0u, 0u, SIGNAL_SEND_FLAG_NONE, &response) !=
			SYSCALL_STATUS_OK)
		return 1;
	(void)cap_drop(capv[VFS_STARTUP_READY]);
	return vfs_server_run(context);
}
