#include "configuration.h"

#include <stdlib.h>
#include <string.h>
#include <yaml.h>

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

static bool parse_document(struct identity_policy* p, yaml_document_t* doc) {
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
		else {
			return false;
		}

		if (!valid || (seen & bit)) return false;
		seen |= bit;
	}

	return seen == 31u && identity_policy_valid(p);
}

syscall_status_t identity_configuration_parse(const uint8_t* data, size_t size, struct identity_policy** out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = NULL;

	if (data == NULL || size == 0u || size > IDENTITY_CONFIG_MAX_SIZE || memchr(data, '\0', size))
		return SYSCALL_STATUS_BAD_ARGUMENT;

	struct identity_policy* p = calloc(1u, sizeof(*p));
	if (p == NULL) return SYSCALL_STATUS_FAILED;
	yaml_parser_t parser;
	yaml_document_t document;
	if (!yaml_parser_initialize(&parser)) {
		free(p);
		return SYSCALL_STATUS_FAILED;
	}

	yaml_parser_set_input_string(&parser, data, size);
	syscall_status_t status = SYSCALL_STATUS_BAD_ARGUMENT;

	if (yaml_parser_load(&parser, &document)) {
		bool valid = parse_document(p, &document);
		yaml_document_delete(&document);
		if (valid && yaml_parser_load(&parser, &document)) {
			if (yaml_document_get_root_node(&document) == NULL && parser.stream_end_produced)
				status = SYSCALL_STATUS_OK;
			yaml_document_delete(&document);
		}
	}

	if (parser.error == YAML_MEMORY_ERROR) status = SYSCALL_STATUS_FAILED;
	yaml_parser_delete(&parser);

	if (status == SYSCALL_STATUS_OK) *out = p;
	else free(p);
	return status;
}
