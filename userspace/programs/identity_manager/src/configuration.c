#include "configuration.h"

#include <stdlib.h>
#include <string.h>
#include <yaml.h>

#define IDENTITY_CONFIG_MAX_FILES 64u

struct configuration_state {
	struct identity_policy* policy;
	char paths[IDENTITY_CONFIG_MAX_FILES][IDENTITY_CONFIG_PATH_MAX + 1u];
	bool active[IDENTITY_CONFIG_MAX_FILES];
	size_t count;
	syscall_status_t error;
};

static bool scalar_equal(const yaml_node_t* node, const char* text) {
	return node != NULL && node->type == YAML_SCALAR_NODE && node->data.scalar.length == strlen(text) &&
	       memcmp(node->data.scalar.value, text, node->data.scalar.length) == 0;
}

static bool scalar_string(const yaml_node_t* node, char* out, size_t capacity) {
	if (node == NULL || node->type != YAML_SCALAR_NODE || node->data.scalar.length == 0u ||
			node->data.scalar.length >= capacity || memchr(node->data.scalar.value, '\0', node->data.scalar.length))
		return false;

	memcpy(out, node->data.scalar.value, node->data.scalar.length);
	out[node->data.scalar.length] = '\0';
	return true;
}

static bool scalar_id(const yaml_node_t* node, uint32_t* out) {
	if (node == NULL || node->type != YAML_SCALAR_NODE || node->data.scalar.style != YAML_PLAIN_SCALAR_STYLE ||
			node->data.scalar.length == 0u)
		return false;

	uint32_t value = 0u;
	for (size_t i = 0u; i < node->data.scalar.length; i++) {
		unsigned char c = node->data.scalar.value[i];
		if (c < '0' || c > '9' || value > (UINT32_MAX - (uint32_t)(c - '0')) / 10u) return false;
		value = value * 10u + (uint32_t)(c - '0');
	}

	if (value == IDENTITY_ID_INVALID) return false;
	*out = value;
	return true;
}

static bool sequence_ids(yaml_document_t* doc, const yaml_node_t* node, uint32_t* out, size_t max, size_t* count) {
	if (node == NULL || node->type != YAML_SEQUENCE_NODE) return false;

	for (yaml_node_item_t* item = node->data.sequence.items.start; item != node->data.sequence.items.top; item++) {
		if (*count == max || !scalar_id(yaml_document_get_node(doc, *item), &out[*count])) return false;
		(*count)++;
	}
	return true;
}

static bool parse_user(struct identity_policy* p, yaml_document_t* doc, const yaml_node_t* node) {
	if (node == NULL || node->type != YAML_MAPPING_NODE || p->user_count == IDENTITY_MAX_USERS) return false;

	struct identity_user_info* u = &p->users[p->user_count];
	uint32_t groups[IDENTITY_MAX_GROUPS];
	size_t group_count = 0u;
	unsigned seen = 0u;

	for (yaml_node_pair_t* pair = node->data.mapping.pairs.start; pair != node->data.mapping.pairs.top; pair++) {
		yaml_node_t* key = yaml_document_get_node(doc, pair->key);
		yaml_node_t* value = yaml_document_get_node(doc, pair->value);
		unsigned bit;
		bool valid;

		if (scalar_equal(key, "uid")) {
			bit = 1u;
			valid = scalar_id(value, &u->uid);
		}
		else if (scalar_equal(key, "name")) {
			bit = 2u;
			valid = scalar_string(value, u->name, sizeof(u->name));
		}
		else if (scalar_equal(key, "primary_gid")) {
			bit = 4u;
			valid = scalar_id(value, &u->primary_gid);
		}
		else if (scalar_equal(key, "home")) {
			bit = 8u;
			valid = scalar_string(value, u->home, sizeof(u->home));
		}
		else if (scalar_equal(key, "groups")) {
			bit = 16u;
			valid = sequence_ids(doc, value, groups, IDENTITY_MAX_GROUPS, &group_count);
		}
		else {
			return false;
		}

		if (!valid || (seen & bit)) return false;
		seen |= bit;
	}

	if ((seen & 15u) != 15u || group_count > IDENTITY_MAX_MEMBERSHIPS - p->membership_count) return false;

	for (size_t i = 0u; i < group_count; i++)
		p->memberships[p->membership_count++] = (struct identity_membership){u->uid, groups[i]};
	p->user_count++;
	return true;
}

static bool parse_group(struct identity_policy* p, yaml_document_t* doc, const yaml_node_t* node) {
	if (node == NULL || node->type != YAML_MAPPING_NODE || p->group_count == IDENTITY_MAX_GROUPS) return false;

	struct identity_group_info* g = &p->groups[p->group_count];
	uint32_t memberships[IDENTITY_MAX_GROUPS], contains[IDENTITY_MAX_GROUPS];
	size_t membership_count = 0u, contains_count = 0u;
	unsigned seen = 0u;

	for (yaml_node_pair_t* pair = node->data.mapping.pairs.start; pair != node->data.mapping.pairs.top; pair++) {
		yaml_node_t* key = yaml_document_get_node(doc, pair->key);
		yaml_node_t* value = yaml_document_get_node(doc, pair->value);
		unsigned bit;
		bool valid;

		if (scalar_equal(key, "gid")) {
			bit = 1u;
			valid = scalar_id(value, &g->gid);
		}
		else if (scalar_equal(key, "name")) {
			bit = 2u;
			valid = scalar_string(value, g->name, sizeof(g->name));
		}
		else if (scalar_equal(key, "member_of")) {
			bit = 4u;
			valid = sequence_ids(doc, value, memberships, IDENTITY_MAX_GROUPS, &membership_count);
		}
		else if (scalar_equal(key, "contains")) {
			bit = 8u;
			valid = sequence_ids(doc, value, contains, IDENTITY_MAX_GROUPS, &contains_count);
		}
		else {
			return false;
		}

		if (!valid || (seen & bit)) return false;
		seen |= bit;
	}

	if ((seen & 3u) != 3u || membership_count + contains_count > IDENTITY_MAX_RELATIONS - p->relation_count)
		return false;

	for (size_t i = 0u; i < membership_count; i++)
		p->relations[p->relation_count++] =
				(struct identity_relation){g->gid, memberships[i], IDENTITY_RELATION_MEMBER};
	for (size_t i = 0u; i < contains_count; i++)
		p->relations[p->relation_count++] = (struct identity_relation){g->gid, contains[i], IDENTITY_RELATION_CONTAINS};
	p->group_count++;
	return true;
}

static bool parse_records(struct identity_policy* p, yaml_document_t* doc, const yaml_node_t* node, bool users) {
	if (node == NULL || node->type != YAML_SEQUENCE_NODE) return false;
	for (yaml_node_item_t* item = node->data.sequence.items.start; item != node->data.sequence.items.top; item++) {
		yaml_node_t* record = yaml_document_get_node(doc, *item);
		if (!(users ? parse_user(p, doc, record) : parse_group(p, doc, record))) return false;
	}
	return true;
}

bool identity_configuration_path_valid(const char* path) {
	if (path == NULL) return false;

	const char* end = memchr(path, '\0', IDENTITY_CONFIG_PATH_MAX + 1u);
	if (end == NULL) return false;

	size_t length = (size_t)(end - path);
	if (length == 0u || length > IDENTITY_CONFIG_PATH_MAX || path[0] == '/' || path[length - 1u] == '/') return false;

	const char* start = path;
	for (const char* c = path;; c++) {
		if (*c != '/' && *c != '\0') continue;

		size_t part = (size_t)(c - start);
		if (part == 0u || (part == 1u && start[0] == '.') || (part == 2u && start[0] == '.' && start[1] == '.'))
			return false;
		if (*c == '\0') return true;

		start = c + 1;
	}
}

static bool read_dependency(struct configuration_state* state, const char* path);

static bool parse_includes(struct configuration_state* state, yaml_document_t* doc, const yaml_node_t* node) {
	if (node == NULL || node->type != YAML_SEQUENCE_NODE) return false;
	for (yaml_node_item_t* item = node->data.sequence.items.start; item != node->data.sequence.items.top; item++) {
		char path[IDENTITY_CONFIG_PATH_MAX + 1u];
		if (!scalar_string(yaml_document_get_node(doc, *item), path, sizeof(path)) || !read_dependency(state, path))
			return false;
	}
	return true;
}

static bool parse_document(struct configuration_state* state, yaml_document_t* doc) {
	struct identity_policy* p = state->policy;
	yaml_node_t* root = yaml_document_get_root_node(doc);
	if (root == NULL || root->type != YAML_MAPPING_NODE) return false;

	unsigned seen = 0u;
	for (yaml_node_pair_t* pair = root->data.mapping.pairs.start; pair != root->data.mapping.pairs.top; pair++) {
		yaml_node_t* key = yaml_document_get_node(doc, pair->key);
		yaml_node_t* value = yaml_document_get_node(doc, pair->value);
		unsigned bit;
		bool valid;

		if (scalar_equal(key, "format_version")) {
			bit = 1u;
			valid = scalar_equal(value, "1");
		}
		else if (scalar_equal(key, "users")) {
			bit = 2u;
			valid = parse_records(p, doc, value, true);
		}
		else if (scalar_equal(key, "groups")) {
			bit = 4u;
			valid = parse_records(p, doc, value, false);
		}
		else if (scalar_equal(key, "retired_uids")) {
			bit = 8u;
			valid = sequence_ids(doc, value, p->retired_users, IDENTITY_MAX_RETIRED, &p->retired_user_count);
		}
		else if (scalar_equal(key, "retired_gids")) {
			bit = 16u;
			valid = sequence_ids(doc, value, p->retired_groups, IDENTITY_MAX_RETIRED, &p->retired_group_count);
		}
		else if (scalar_equal(key, "includes")) {
			bit = 32u;
			valid = parse_includes(state, doc, value);
		}
		else {
			return false;
		}

		if (!valid || (seen & bit)) return false;
		seen |= bit;
	}

	return (seen & 31u) == 31u;
}

static bool parse_data(struct configuration_state* state, const uint8_t* data, size_t size) {
	if (data == NULL || size == 0u || size > IDENTITY_CONFIG_MAX_SIZE || memchr(data, '\0', size)) return false;
	yaml_parser_t parser;
	yaml_document_t document;
	if (!yaml_parser_initialize(&parser)) {
		state->error = SYSCALL_STATUS_FAILED;
		return false;
	}

	yaml_parser_set_input_string(&parser, data, size);

	bool valid = false;
	if (yaml_parser_load(&parser, &document)) {
		valid = parse_document(state, &document);
		yaml_document_delete(&document);
		if (valid && yaml_parser_load(&parser, &document)) {
			valid = yaml_document_get_root_node(&document) == NULL && parser.stream_end_produced;
			yaml_document_delete(&document);
		}
		else {
			valid = false;
		}
	}
	if (parser.error == YAML_MEMORY_ERROR) state->error = SYSCALL_STATUS_FAILED;
	yaml_parser_delete(&parser);
	return valid;
}

static bool read_dependency(struct configuration_state* state, const char* path) {
	if (!identity_configuration_path_valid(path)) return false;

	for (size_t i = 0u; i < state->count; i++)
		if (strcmp(state->paths[i], path) == 0) return !state->active[i];

	if (state->count == IDENTITY_CONFIG_MAX_FILES) return false;

	size_t index = state->count++;
	strcpy(state->paths[index], path);
	state->active[index] = true;

	uint8_t* data = NULL;
	size_t size = 0u;
	syscall_status_t status = identity_configuration_read_file(path, &data, &size);
	bool valid = status == SYSCALL_STATUS_OK && parse_data(state, data, size);
	if (status != SYSCALL_STATUS_OK) state->error = status;

	free(data);
	state->active[index] = false;
	return valid;
}

static syscall_status_t begin(struct configuration_state** out, struct identity_policy** policy) {
	if (policy == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*policy = NULL;
	struct configuration_state* state = calloc(1u, sizeof(*state));
	if (state == NULL) return SYSCALL_STATUS_FAILED;
	state->policy = calloc(1u, sizeof(*state->policy));
	if (state->policy == NULL) {
		free(state);
		return SYSCALL_STATUS_FAILED;
	}
	state->error = SYSCALL_STATUS_BAD_ARGUMENT;
	*out = state;
	return SYSCALL_STATUS_OK;
}

static syscall_status_t finish(struct configuration_state* state, bool valid, struct identity_policy** out) {
	syscall_status_t status = state->error;
	if (valid && identity_policy_valid(state->policy)) {
		*out = state->policy;
		status = SYSCALL_STATUS_OK;
	}
	else {
		free(state->policy);
	}
	free(state);
	return status;
}

syscall_status_t identity_configuration_parse(const uint8_t* data, size_t size, struct identity_policy** out) {
	struct configuration_state* state;
	syscall_status_t status = begin(&state, out);
	if (status != SYSCALL_STATUS_OK) return status;
	return finish(state, parse_data(state, data, size), out);
}

syscall_status_t identity_configuration_load(const char* path, struct identity_policy** out) {
	struct configuration_state* state;
	syscall_status_t status = begin(&state, out);
	if (status != SYSCALL_STATUS_OK) return status;
	return finish(state, read_dependency(state, path), out);
}
