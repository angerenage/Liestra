#pragma once

#include <stdbool.h>
#include <stddef.h>

#include <protocol/identity_manager.h>

#define IDENTITY_MAX_USERS 256u
#define IDENTITY_MAX_GROUPS 256u
#define IDENTITY_MAX_MEMBERSHIPS 2048u
#define IDENTITY_MAX_RELATIONS 2048u
#define IDENTITY_MAX_RETIRED 4096u

struct identity_policy {
	size_t user_count, group_count, membership_count, relation_count;
	size_t retired_user_count, retired_group_count;
	struct identity_user_info users[IDENTITY_MAX_USERS];
	struct identity_group_info groups[IDENTITY_MAX_GROUPS];
	struct identity_membership memberships[IDENTITY_MAX_MEMBERSHIPS];
	struct identity_relation relations[IDENTITY_MAX_RELATIONS];
	identity_uid_t retired_users[IDENTITY_MAX_RETIRED];
	identity_gid_t retired_groups[IDENTITY_MAX_RETIRED];
};

/* Exact path selected for one authorization. The kernel tracks descendants. */
struct identity_path {
	identity_uid_t uid;
	identity_gid_t identity_gid;
	identity_gid_t first;
	size_t count;
	struct identity_relation edges[IDENTITY_MAX_GROUPS - 1u];
};
/* Returns the user with uid, or NULL if it is not in the policy. */
const struct identity_user_info* identity_policy_user(const struct identity_policy* p, identity_uid_t uid);

/* Returns the group with gid, or NULL if it is not in the policy. */
const struct identity_group_info* identity_policy_group(const struct identity_policy* p, identity_gid_t gid);

/* Validates identity uniqueness, references, and the acyclic group graph. */
bool identity_policy_valid(const struct identity_policy* p);

/* Rejects replacements that resurrect identifiers removed by an earlier policy. */
bool identity_policy_replacement_valid(const struct identity_policy* old, const struct identity_policy* next);

/* Finds the shortest permitted membership or elevation path to target. */
bool identity_policy_find_path(const struct identity_policy* p, identity_uid_t uid, identity_gid_t gid,
		identity_gid_t target, bool elevation, struct identity_path* out);

/* Checks whether an authorization path remains valid in the policy. */
bool identity_policy_path_valid(const struct identity_policy* p, const struct identity_path* path);
