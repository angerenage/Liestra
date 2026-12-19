#pragma once

#include <base/syscall.h>

#include <protocol/identity_manager.h>

/* Retrieves namespace metadata, including its current policy revision. */
syscall_status_t identity_get_info(cap_id_t manager, struct identity_namespace_info* out);

/* Lists users matching filter; NULL enumerates all users. */
syscall_status_t identity_list_users(cap_id_t manager, const struct identity_filter* filter, size_t offset,
		struct identity_user_info* out, size_t capacity, size_t* returned);

/* Lists groups matching filter; NULL enumerates all groups. */
syscall_status_t identity_list_groups(cap_id_t manager, const struct identity_filter* filter, size_t offset,
		struct identity_group_info* out, size_t capacity, size_t* returned);

/* Lists direct user-to-group memberships matching filter. */
syscall_status_t identity_list_memberships(cap_id_t manager, const struct identity_filter* filter, size_t offset,
		struct identity_membership* out, size_t capacity, size_t* returned);

/* Lists directed group relationships matching filter. */
syscall_status_t identity_list_relations(cap_id_t manager, const struct identity_filter* filter, size_t offset,
		struct identity_relation* out, size_t capacity, size_t* returned);

/* Returns the unique user with uid, if it exists. */
syscall_status_t identity_get_user(cap_id_t manager, identity_uid_t uid, struct identity_user_info* out);

/* Returns the unique group with gid, if it exists. */
syscall_status_t identity_get_group(cap_id_t manager, identity_gid_t gid, struct identity_group_info* out);

/* Returns the unique user named name, if it exists. */
syscall_status_t identity_find_user(cap_id_t manager, const char* name, struct identity_user_info* out);

/* Returns the unique group named name, if it exists. */
syscall_status_t identity_find_group(cap_id_t manager, const char* name, struct identity_group_info* out);

/* Lists visible context associations; source is mandatory outside the admin grant. */
syscall_status_t identity_list_contexts(cap_id_t manager, cap_id_t source, const struct identity_filter* filter,
		size_t offset, struct identity_context_info* out, size_t capacity, size_t* returned);

/* Retrieves the identity association for a context proof. */
syscall_status_t identity_get_context(cap_id_t manager, cap_id_t context, struct identity_context_info* out);

/* Associates uid with a context through the binder grant. */
syscall_status_t identity_set_user(cap_id_t binder, cap_id_t context, identity_uid_t uid);

/* Associates gid with a context through the binder grant. */
syscall_status_t identity_set_group(cap_id_t binder, cap_id_t context, identity_gid_t gid);

/* Authorizes exactly one UID/GID and returns an opaque derivation grant. */
syscall_status_t identity_authorize(
		cap_id_t manager, cap_id_t source, identity_uid_t uid, identity_gid_t gid, cap_id_t* out);

/* Obtains the target group's context, differing target UIDs require authentication. */
syscall_status_t identity_elevate(
		cap_id_t manager, cap_id_t source, identity_gid_t gid, cap_rights_t rights, cap_id_t* out);

/* Reloads the identities from a configuration file. */
syscall_status_t identity_reload(cap_id_t admin, const char* path);

/* Install a Session Manager authenticator, or pass INVALID to clear it.
 * On installation, out_delegated receives the revocable grant sent to the manager. */
syscall_status_t identity_set_authenticator(cap_id_t admin, cap_id_t authenticator, cap_id_t* out_delegated);
