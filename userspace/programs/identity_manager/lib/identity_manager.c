#include <string.h>

#include <system/capability.h>
#include <runtime/identity_manager.h>

static syscall_status_t fixed_call(cap_id_t cap, const void* req, size_t size, void* out, size_t response) {
	if (cap == CAP_ID_INVALID || (response != 0u && out == NULL)) return SYSCALL_STATUS_BAD_ARGUMENT;
	syscall_result_t result = cap_call_syscall(cap, req, size, out, response);
	if (result.status != SYSCALL_STATUS_OK) return result.status;
	return result.value == response ? SYSCALL_STATUS_OK : SYSCALL_STATUS_FAILED;
}

static syscall_status_t header_call(cap_id_t cap, uint32_t op, void* out, size_t size) {
	const struct identity_request_header req = {.op = op};
	return fixed_call(cap, &req, sizeof(req), out, size);
}

syscall_status_t identity_get_info(cap_id_t manager, struct identity_namespace_info* out) {
	return header_call(manager, IDENTITY_OP_GET_INFO, out, sizeof(*out));
}

static syscall_status_t transfer_proof(cap_id_t manager, cap_id_t source, cap_rights_t rights, cap_id_t* out) {
	if (source == CAP_ID_INVALID) return SYSCALL_STATUS_BAD_ARGUMENT;

	struct identity_namespace_info info;
	syscall_status_t status = identity_get_info(manager, &info);

	if (status != SYSCALL_STATUS_OK) return status;

	if (info.manager_pid == PROCESS_PID_INVALID || info.environment == ENVIRONMENT_ID_INVALID)
		return SYSCALL_STATUS_FAILED;

	return cap_delegate(source, info.manager_pid, rights, out);
}

static syscall_status_t proof_call(cap_id_t manager, cap_id_t source, cap_rights_t rights, cap_id_t* proof, void* req,
		size_t request_size, void* response, size_t response_size) {
	syscall_status_t status = transfer_proof(manager, source, rights, proof);

	if (status != SYSCALL_STATUS_OK) return status;

	status = fixed_call(manager, req, request_size, response, response_size);

	if (status != SYSCALL_STATUS_OK) (void)cap_revoke(*proof, 0u);
	return status;
}

static syscall_status_t page_call(cap_id_t manager, uint32_t op, cap_id_t source, const struct identity_filter* filter,
		size_t offset, void* out, size_t size, size_t capacity, size_t* returned) {
	if (returned == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*returned = 0u;

	/* Validate the caller's buffer before creating a transferable proof. */
	if (manager == CAP_ID_INVALID || capacity > CAP_MAX_RESPONSE_SIZE / size || (capacity != 0u && out == NULL))
		return SYSCALL_STATUS_BAD_ARGUMENT;

	struct identity_list_request req = {
		.header = {.op = op},
		.offset = offset,
		.capacity = capacity,
		.filter = IDENTITY_FILTER_INIT,
		.source_context = CAP_ID_INVALID
	};
	if (filter != NULL) req.filter = *filter;

	if (source != CAP_ID_INVALID) {
		syscall_status_t status = transfer_proof(manager, source, IDENTITY_CONTEXT_PROOF_RIGHTS, &req.source_context);
		if (status != SYSCALL_STATUS_OK) return status;
	}

	syscall_result_t result = cap_call_syscall(manager, &req, sizeof(req), out, capacity * size);

	if (result.status != SYSCALL_STATUS_OK) {
		if (req.source_context != CAP_ID_INVALID) (void)cap_revoke(req.source_context, 0u);
		return result.status;
	}

	if (result.value > capacity * size || result.value % size != 0u) return SYSCALL_STATUS_FAILED;

	*returned = result.value / size;
	return SYSCALL_STATUS_OK;
}

syscall_status_t identity_list_users(cap_id_t m, const struct identity_filter* f, size_t offset,
		struct identity_user_info* out, size_t capacity, size_t* returned) {
	return page_call(m, IDENTITY_OP_LIST_USERS, CAP_ID_INVALID, f, offset, out, sizeof(*out), capacity, returned);
}

syscall_status_t identity_list_groups(cap_id_t m, const struct identity_filter* f, size_t offset,
		struct identity_group_info* out, size_t capacity, size_t* returned) {
	return page_call(m, IDENTITY_OP_LIST_GROUPS, CAP_ID_INVALID, f, offset, out, sizeof(*out), capacity, returned);
}

syscall_status_t identity_list_memberships(cap_id_t m, const struct identity_filter* f, size_t offset,
		struct identity_membership* out, size_t capacity, size_t* returned) {
	return page_call(m, IDENTITY_OP_LIST_MEMBERSHIPS, CAP_ID_INVALID, f, offset, out, sizeof(*out), capacity, returned);
}

syscall_status_t identity_list_relations(cap_id_t m, const struct identity_filter* f, size_t offset,
		struct identity_relation* out, size_t capacity, size_t* returned) {
	return page_call(m, IDENTITY_OP_LIST_RELATIONS, CAP_ID_INVALID, f, offset, out, sizeof(*out), capacity, returned);
}

syscall_status_t identity_list_contexts(cap_id_t m, cap_id_t source, const struct identity_filter* f, size_t offset,
		struct identity_context_info* out, size_t capacity, size_t* returned) {
	return page_call(m, IDENTITY_OP_LIST_CONTEXTS, source, f, offset, out, sizeof(*out), capacity, returned);
}

static syscall_status_t unique_user(cap_id_t m, const struct identity_filter* f, struct identity_user_info* out) {
	size_t count;
	syscall_status_t status = identity_list_users(m, f, 0u, out, 1u, &count);
	return status == SYSCALL_STATUS_OK && count == 0u ? SYSCALL_STATUS_UNAVAILABLE : status;
}

static syscall_status_t unique_group(cap_id_t m, const struct identity_filter* f, struct identity_group_info* out) {
	size_t count;
	syscall_status_t status = identity_list_groups(m, f, 0u, out, 1u, &count);
	return status == SYSCALL_STATUS_OK && count == 0u ? SYSCALL_STATUS_UNAVAILABLE : status;
}

syscall_status_t identity_get_user(cap_id_t m, identity_uid_t uid, struct identity_user_info* out) {
	if (uid == IDENTITY_ID_INVALID) return SYSCALL_STATUS_BAD_ARGUMENT;
	struct identity_filter f = IDENTITY_FILTER_INIT;
	f.uid = uid;
	return unique_user(m, &f, out);
}

syscall_status_t identity_get_group(cap_id_t m, identity_gid_t gid, struct identity_group_info* out) {
	if (gid == IDENTITY_ID_INVALID) return SYSCALL_STATUS_BAD_ARGUMENT;
	struct identity_filter f = IDENTITY_FILTER_INIT;
	f.gid = gid;
	return unique_group(m, &f, out);
}

static bool set_name(struct identity_filter* f, const char* name) {
	if (name == NULL) return false;
	size_t length = strlen(name);
	if (length == 0u || length > IDENTITY_NAME_MAX) return false;
	memcpy(f->name, name, length + 1u);
	return true;
}

syscall_status_t identity_find_user(cap_id_t m, const char* name, struct identity_user_info* out) {
	struct identity_filter f = IDENTITY_FILTER_INIT;
	return set_name(&f, name) ? unique_user(m, &f, out) : SYSCALL_STATUS_BAD_ARGUMENT;
}

syscall_status_t identity_find_group(cap_id_t m, const char* name, struct identity_group_info* out) {
	struct identity_filter f = IDENTITY_FILTER_INIT;
	return set_name(&f, name) ? unique_group(m, &f, out) : SYSCALL_STATUS_BAD_ARGUMENT;
}

syscall_status_t identity_get_context(cap_id_t m, cap_id_t context, struct identity_context_info* out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	struct identity_context_request req = {.header = {.op = IDENTITY_OP_GET_CONTEXT}};
	return proof_call(m, context, IDENTITY_CONTEXT_PROOF_RIGHTS, &req.context, &req, sizeof(req), out, sizeof(*out));
}

static syscall_status_t set_binding(cap_id_t m, cap_id_t context, uint32_t op, uint32_t id) {
	struct identity_set_request req = {.header = {.op = op}, .id = id};
	return proof_call(m, context, IDENTITY_CONTEXT_ADMIN_RIGHTS, &req.context, &req, sizeof(req), NULL, 0u);
}

syscall_status_t identity_set_user(cap_id_t binder, cap_id_t context, identity_uid_t uid) {
	return set_binding(binder, context, IDENTITY_OP_SET_USER, uid);
}

syscall_status_t identity_set_group(cap_id_t binder, cap_id_t context, identity_gid_t gid) {
	return set_binding(binder, context, IDENTITY_OP_SET_GROUP, gid);
}

static syscall_status_t result_grant(
		syscall_status_t status, const struct identity_cap_response* response, cap_id_t* out) {
	if (status != SYSCALL_STATUS_OK) return status;
	if (response->capability == CAP_ID_INVALID) return SYSCALL_STATUS_FAILED;
	*out = response->capability;
	return SYSCALL_STATUS_OK;
}

syscall_status_t identity_authorize(
		cap_id_t m, cap_id_t source, identity_uid_t uid, identity_gid_t gid, cap_id_t* out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = CAP_ID_INVALID;
	if ((uid == IDENTITY_ID_INVALID) == (gid == IDENTITY_ID_INVALID)) return SYSCALL_STATUS_BAD_ARGUMENT;
	struct identity_authorize_request req = {.header = {.op = IDENTITY_OP_AUTHORIZE}, .uid = uid, .gid = gid};
	struct identity_cap_response response = {0};
	syscall_status_t status = proof_call(
			m, source, IDENTITY_CONTEXT_SOURCE_RIGHTS, &req.context, &req, sizeof(req), &response, sizeof(response));
	return result_grant(status, &response, out);
}

syscall_status_t identity_elevate(cap_id_t m, cap_id_t source, identity_gid_t gid, cap_rights_t rights, cap_id_t* out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = CAP_ID_INVALID;
	if (gid == IDENTITY_ID_INVALID || (rights & CAP_CALL) == 0u || (rights & ~CONTEXT_DEFAULT_RIGHTS) != 0u)
		return SYSCALL_STATUS_BAD_ARGUMENT;
	struct identity_elevate_request req = {.header = {.op = IDENTITY_OP_ELEVATE}, .gid = gid, .rights = rights};
	struct identity_cap_response response = {0};
	syscall_status_t status = proof_call(m,
			source,
			IDENTITY_CONTEXT_SOURCE_RIGHTS,
			&req.source_context,
			&req,
			sizeof(req),
			&response,
			sizeof(response));
	return result_grant(status, &response, out);
}

syscall_status_t identity_reload(cap_id_t admin, const char* path) {
	if (path == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;

	const char* end = memchr(path, '\0', IDENTITY_CONFIG_PATH_MAX + 1u);
	if (end == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;

	size_t length = (size_t)(end - path);
	if (length == 0u || length > IDENTITY_CONFIG_PATH_MAX) return SYSCALL_STATUS_BAD_ARGUMENT;

	struct identity_reload_request req = {.header = {.op = IDENTITY_OP_RELOAD}};
	memcpy(req.path, path, length);
	return fixed_call(admin, &req, sizeof(req), NULL, 0u);
}

syscall_status_t identity_set_authenticator(cap_id_t admin, cap_id_t authenticator, cap_id_t* out_delegated) {
	if (out_delegated != NULL) *out_delegated = CAP_ID_INVALID;
	if (admin == CAP_ID_INVALID || (authenticator != CAP_ID_INVALID && out_delegated == NULL))
		return SYSCALL_STATUS_BAD_ARGUMENT;

	struct identity_set_authenticator_request req = {.header = {.op = IDENTITY_OP_SET_AUTHENTICATOR}};
	if (authenticator != CAP_ID_INVALID) {
		syscall_status_t status =
				transfer_proof(admin, authenticator, IDENTITY_AUTHENTICATOR_RIGHTS, &req.authenticator);
		if (status != SYSCALL_STATUS_OK) return status;
	}

	syscall_status_t status = fixed_call(admin, &req, sizeof(req), NULL, 0u);
	if (status != SYSCALL_STATUS_OK) {
		if (req.authenticator != CAP_ID_INVALID) (void)cap_revoke(req.authenticator, 0u);
		return status;
	}
	if (out_delegated != NULL) *out_delegated = req.authenticator;
	return SYSCALL_STATUS_OK;
}
