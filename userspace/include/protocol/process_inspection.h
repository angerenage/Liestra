#pragma once

#include <base/process_domain.h>

#include <protocol/context_manager.h>

#define PROCESS_INSPECTION_NAMESPACE "system"
#define PROCESS_INSPECTION_PROTOCOL_NAME "process-inspection"
#define PROCESS_INSPECTION_SERVICE_NAME "default"
#define PROCESS_INSPECTION_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ))

enum process_inspection_op {
	PROCESS_INSPECTION_OP_LIST = 0u,
};

/* INVALID domain and environment filters do not narrow the caller's scope. */
struct process_inspection_list_request {
	uint32_t op;
	uint32_t recursive;
	process_domain_id_t domain;
	environment_id_t environment;
	uint64_t offset;
	uint64_t capacity;
};

/* Results are process_domain_process_info records. The response byte count
 * determines the page length, pagination does not provide a stable snapshot. */
