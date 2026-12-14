#include "policy.h"

#include <string.h>

static size_t group_index(const struct identity_policy* p, identity_gid_t gid) {
	for (size_t i = 0u; i < p->group_count; i++)
		if (p->groups[i].gid == gid) return i;
	return p->group_count;
}

const struct identity_user_info* identity_policy_user(const struct identity_policy* p, identity_uid_t uid) {
	for (size_t i = 0u; i < p->user_count; i++)
		if (p->users[i].uid == uid) return &p->users[i];
	return NULL;
}

const struct identity_group_info* identity_policy_group(const struct identity_policy* p, identity_gid_t gid) {
	size_t i = group_index(p, gid);
	return i == p->group_count ? NULL : &p->groups[i];
}

static bool id_in(const uint32_t* ids, size_t count, uint32_t id) {
	for (size_t i = 0u; i < count; i++)
		if (ids[i] == id) return true;
	return false;
}

static bool member(const struct identity_policy* p, identity_uid_t uid, identity_gid_t gid) {
	const struct identity_user_info* user = identity_policy_user(p, uid);
	if (user == NULL) return false;
	if (user->primary_gid == gid) return true;
	for (size_t i = 0u; i < p->membership_count; i++)
		if (p->memberships[i].uid == uid && p->memberships[i].gid == gid) return true;
	return false;
}

static bool relation_equal(const struct identity_relation* a, const struct identity_relation* b) {
	return a->from == b->from && a->to == b->to && a->kind == b->kind;
}

static bool has_relation(const struct identity_policy* p, const struct identity_relation* r) {
	for (size_t i = 0u; i < p->relation_count; i++)
		if (relation_equal(&p->relations[i], r)) return true;
	return false;
}

static bool name_valid(const char* name) {
	const char* end = memchr(name, '\0', IDENTITY_NAME_MAX + 1u);
	if (end == NULL || end == name) return false;
	for (const char* c = name; c < end; c++)
		if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '_' ||
					*c == '-' || *c == '.'))
			return false;
	return true;
}

bool identity_policy_valid(const struct identity_policy* p) {
	if (p == NULL || p->user_count > IDENTITY_MAX_USERS || p->group_count > IDENTITY_MAX_GROUPS ||
			p->membership_count > IDENTITY_MAX_MEMBERSHIPS || p->relation_count > IDENTITY_MAX_RELATIONS ||
			p->retired_user_count > IDENTITY_MAX_RETIRED || p->retired_group_count > IDENTITY_MAX_RETIRED)
		return false;

	for (size_t i = 0u; i < p->retired_user_count; i++)
		if (p->retired_users[i] == IDENTITY_ID_INVALID || id_in(p->retired_users, i, p->retired_users[i])) return false;
	for (size_t i = 0u; i < p->retired_group_count; i++)
		if (p->retired_groups[i] == IDENTITY_ID_INVALID || id_in(p->retired_groups, i, p->retired_groups[i]))
			return false;

	for (size_t i = 0u; i < p->group_count; i++) {
		const struct identity_group_info* g = &p->groups[i];
		if (g->gid == IDENTITY_ID_INVALID || !name_valid(g->name) ||
				id_in(p->retired_groups, p->retired_group_count, g->gid))
			return false;
		for (size_t j = 0u; j < i; j++)
			if (p->groups[j].gid == g->gid || strcmp(p->groups[j].name, g->name) == 0) return false;
	}

	for (size_t i = 0u; i < p->user_count; i++) {
		const struct identity_user_info* u = &p->users[i];
		if (u->uid == IDENTITY_ID_INVALID || !name_valid(u->name) || u->home[0] != '/' ||
				memchr(u->home, '\0', sizeof(u->home)) == NULL || !identity_policy_group(p, u->primary_gid) ||
				id_in(p->retired_users, p->retired_user_count, u->uid))
			return false;
		for (size_t j = 0u; j < i; j++)
			if (p->users[j].uid == u->uid || strcmp(p->users[j].name, u->name) == 0) return false;
	}

	for (size_t i = 0u; i < p->membership_count; i++) {
		const struct identity_membership* m = &p->memberships[i];
		const struct identity_user_info* u = identity_policy_user(p, m->uid);
		if (u == NULL || !identity_policy_group(p, m->gid) || u->primary_gid == m->gid) return false;
		for (size_t j = 0u; j < i; j++)
			if (p->memberships[j].uid == m->uid && p->memberships[j].gid == m->gid) return false;
	}
	/* Reject cycles in the combined graph, including mixed edge types. */
	size_t indegree[IDENTITY_MAX_GROUPS] = {0};
	for (size_t i = 0u; i < p->relation_count; i++) {
		const struct identity_relation* r = &p->relations[i];
		size_t from = group_index(p, r->from), to = group_index(p, r->to);
		if (from == p->group_count || to == p->group_count || from == to ||
				(r->kind != IDENTITY_RELATION_MEMBER && r->kind != IDENTITY_RELATION_CONTAINS))
			return false;
		for (size_t j = 0u; j < i; j++)
			if (relation_equal(r, &p->relations[j])) return false;
		indegree[to]++;
	}

	size_t queue[IDENTITY_MAX_GROUPS], head = 0u, tail = 0u;
	for (size_t i = 0u; i < p->group_count; i++)
		if (indegree[i] == 0u) queue[tail++] = i;
	while (head < tail) {
		identity_gid_t gid = p->groups[queue[head++]].gid;
		for (size_t j = 0u; j < p->relation_count; j++)
			if (p->relations[j].from == gid) {
				size_t to = group_index(p, p->relations[j].to);
				if (--indegree[to] == 0u) queue[tail++] = to;
			}
	}
	return tail == p->group_count;
}

bool identity_policy_replacement_valid(const struct identity_policy* old, const struct identity_policy* next) {
	if (!identity_policy_valid(next)) return false;
	if (old == NULL) return true;

	for (size_t i = 0u; i < old->retired_user_count; i++)
		if (!id_in(next->retired_users, next->retired_user_count, old->retired_users[i])) return false;
	for (size_t i = 0u; i < old->retired_group_count; i++)
		if (!id_in(next->retired_groups, next->retired_group_count, old->retired_groups[i])) return false;

	for (size_t i = 0u; i < old->user_count; i++)
		if (!identity_policy_user(next, old->users[i].uid) &&
				!id_in(next->retired_users, next->retired_user_count, old->users[i].uid))
			return false;
	for (size_t i = 0u; i < old->group_count; i++)
		if (!identity_policy_group(next, old->groups[i].gid) &&
				!id_in(next->retired_groups, next->retired_group_count, old->groups[i].gid))
			return false;

	return true;
}

bool identity_policy_find_path(const struct identity_policy* p, identity_uid_t uid, identity_gid_t gid,
		identity_gid_t target, bool elevation, struct identity_path* out) {
	if (p == NULL || out == NULL || (uid == IDENTITY_ID_INVALID && gid == IDENTITY_ID_INVALID)) return false;

	size_t destination = group_index(p, target);
	if (destination == p->group_count) return false;

	/* Multi-source BFS with a shortest path. Record which identity actually
	 * supplied the first group, even when both UID and GID are bound. */
	bool seen[IDENTITY_MAX_GROUPS] = {0}, from_uid[IDENTITY_MAX_GROUPS] = {0};
	size_t previous[IDENTITY_MAX_GROUPS], queue[IDENTITY_MAX_GROUPS], head = 0u, tail = 0u;

	for (size_t i = 0u; i < p->group_count; i++) {
		identity_gid_t candidate = p->groups[i].gid;
		from_uid[i] = uid != IDENTITY_ID_INVALID && member(p, uid, candidate);
		if (from_uid[i] || candidate == gid) {
			seen[i] = true;
			previous[i] = p->relation_count;
			queue[tail++] = i;
		}
	}

	while (head < tail && !seen[destination]) {
		identity_gid_t from = p->groups[queue[head++]].gid;
		for (size_t i = 0u; i < p->relation_count; i++) {
			const struct identity_relation* edge = &p->relations[i];
			if (edge->from != from || (!elevation && edge->kind != IDENTITY_RELATION_MEMBER)) continue;
			size_t to = group_index(p, edge->to);
			if (!seen[to]) {
				seen[to] = true;
				previous[to] = i;
				queue[tail++] = to;
			}
		}
	}

	if (!seen[destination]) return false;

	*out = (struct identity_path){0};
	while (previous[destination] != p->relation_count) {
		const struct identity_relation* edge = &p->relations[previous[destination]];
		out->edges[out->count++] = *edge;
		destination = group_index(p, edge->from);
	}

	out->first = p->groups[destination].gid;
	out->uid = from_uid[destination] ? uid : IDENTITY_ID_INVALID;
	out->identity_gid = from_uid[destination] ? IDENTITY_ID_INVALID : gid;
	for (size_t i = 0u; i < out->count / 2u; i++) {
		struct identity_relation edge = out->edges[i];
		out->edges[i] = out->edges[out->count - i - 1u];
		out->edges[out->count - i - 1u] = edge;
	}
	return true;
}

bool identity_policy_path_valid(const struct identity_policy* p, const struct identity_path* path) {
	if (p == NULL || path == NULL || path->count >= IDENTITY_MAX_GROUPS) return false;

	if (path->first == IDENTITY_ID_INVALID)
		return path->uid != IDENTITY_ID_INVALID && path->identity_gid == IDENTITY_ID_INVALID && path->count == 0u &&
		       identity_policy_user(p, path->uid) != NULL;
	if (!identity_policy_group(p, path->first)) return false;

	if (path->uid != IDENTITY_ID_INVALID) {
		if (path->identity_gid != IDENTITY_ID_INVALID || !member(p, path->uid, path->first)) return false;
	}
	else if (path->identity_gid != path->first) {
		return false;
	}

	identity_gid_t last = path->first;
	for (size_t i = 0u; i < path->count; i++) {
		const struct identity_relation* edge = &path->edges[i];
		if (edge->from != last || !has_relation(p, edge)) return false;
		last = edge->to;
	}
	return true;
}
