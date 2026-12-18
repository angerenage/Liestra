#include "credentials.h"

#include <argon2.h>
#include <encoding.h>
#include <stdlib.h>
#include <string.h>
#include <yaml.h>

#include <system/capability.h>

#define ARGON2_MEMORY_MIN_KIB 19456u
#define ARGON2_MEMORY_MAX_KIB 65536u
#define ARGON2_ITERATIONS_MIN 2u
#define ARGON2_ITERATIONS_MAX 6u
#define ARGON2_LANES_MAX 4u
#define ARGON2_SALT_MIN_BYTES 16u
#define ARGON2_TAG_MIN_BYTES 16u

static bool scalar_equal(const yaml_node_t* node, const char* text) {
	return node != NULL && node->type == YAML_SCALAR_NODE && node->data.scalar.length == strlen(text) &&
	       memcmp(node->data.scalar.value, text, node->data.scalar.length) == 0;
}

static bool scalar_uid(const yaml_node_t* node, identity_uid_t* out) {
	if (node == NULL || node->type != YAML_SCALAR_NODE || node->data.scalar.style != YAML_PLAIN_SCALAR_STYLE ||
			node->data.scalar.length == 0u)
		return false;

	uint32_t uid = 0u;
	for (size_t i = 0u; i < node->data.scalar.length; i++) {
		unsigned char digit = node->data.scalar.value[i];
		if (digit < '0' || digit > '9' || uid > (UINT32_MAX - (uint32_t)(digit - '0')) / 10u) return false;
		uid = uid * 10u + (uint32_t)(digit - '0');
	}

	if (uid == IDENTITY_ID_INVALID) return false;
	*out = uid;
	return true;
}

static bool hash_valid(const char* hash) {
	uint8_t salt[SESSION_HASH_MAX];
	uint8_t tag[SESSION_HASH_MAX];
	argon2_context context = {.salt = salt, .saltlen = sizeof(salt), .out = tag, .outlen = sizeof(tag)};

	/* Check the encoded parameters before allowing the verifier to allocate memory. */
	if (decode_string(&context, hash, Argon2_id) != ARGON2_OK) return false;

	return context.version == ARGON2_VERSION_13 && context.m_cost >= ARGON2_MEMORY_MIN_KIB &&
	       context.m_cost <= ARGON2_MEMORY_MAX_KIB && context.t_cost >= ARGON2_ITERATIONS_MIN &&
	       context.t_cost <= ARGON2_ITERATIONS_MAX && context.lanes >= 1u && context.lanes <= ARGON2_LANES_MAX &&
	       context.saltlen >= ARGON2_SALT_MIN_BYTES && context.outlen >= ARGON2_TAG_MIN_BYTES;
}

static bool parse_entry(struct session_credentials* credentials, yaml_document_t* document, const yaml_node_t* node) {
	if (node == NULL || node->type != YAML_MAPPING_NODE || credentials->count == SESSION_MAX_CREDENTIALS) return false;

	struct session_credential* credential = &credentials->entries[credentials->count];
	unsigned seen = 0u;

	for (yaml_node_pair_t* pair = node->data.mapping.pairs.start; pair != node->data.mapping.pairs.top; pair++) {
		yaml_node_t* key = yaml_document_get_node(document, pair->key);
		yaml_node_t* value = yaml_document_get_node(document, pair->value);
		unsigned field;

		if (scalar_equal(key, "uid")) {
			field = 1u;
			if (!scalar_uid(value, &credential->uid)) return false;
		}
		else if (scalar_equal(key, "argon2id")) {
			field = 2u;
			if (value == NULL || value->type != YAML_SCALAR_NODE || value->data.scalar.length == 0u ||
					value->data.scalar.length > SESSION_HASH_MAX ||
					memchr(value->data.scalar.value, '\0', value->data.scalar.length) != NULL)
				return false;

			memcpy(credential->hash, value->data.scalar.value, value->data.scalar.length);
			credential->hash[value->data.scalar.length] = '\0';
			if (!hash_valid(credential->hash)) return false;
		}
		else {
			return false;
		}

		if (seen & field) return false;
		seen |= field;
	}

	if (seen != 3u) return false;
	for (size_t i = 0u; i < credentials->count; i++)
		if (credentials->entries[i].uid == credential->uid) return false;

	credentials->count++;
	return true;
}

static bool parse_entries(struct session_credentials* credentials, yaml_document_t* document, const yaml_node_t* node) {
	if (node == NULL || node->type != YAML_SEQUENCE_NODE) return false;

	for (yaml_node_item_t* item = node->data.sequence.items.start; item != node->data.sequence.items.top; item++)
		if (!parse_entry(credentials, document, yaml_document_get_node(document, *item))) return false;

	return true;
}

static bool parse_document(struct session_credentials* credentials, yaml_document_t* document) {
	yaml_node_t* root = yaml_document_get_root_node(document);
	if (root == NULL || root->type != YAML_MAPPING_NODE) return false;

	unsigned seen = 0u;
	for (yaml_node_pair_t* pair = root->data.mapping.pairs.start; pair != root->data.mapping.pairs.top; pair++) {
		yaml_node_t* key = yaml_document_get_node(document, pair->key);
		yaml_node_t* value = yaml_document_get_node(document, pair->value);
		unsigned field;

		if (scalar_equal(key, "format_version")) {
			field = 1u;
			if (!scalar_equal(value, "1")) return false;
		}
		else if (scalar_equal(key, "credentials")) {
			field = 2u;
			if (!parse_entries(credentials, document, value)) return false;
		}
		else {
			return false;
		}

		if (seen & field) return false;
		seen |= field;
	}

	return seen == 3u;
}

syscall_status_t session_credentials_parse(const uint8_t* data, size_t size, struct session_credentials** out) {
	if (out == NULL) return SYSCALL_STATUS_BAD_ARGUMENT;
	*out = NULL;

	if (data == NULL || size == 0u || size > SESSION_CONFIG_MAX_SIZE || memchr(data, '\0', size))
		return SYSCALL_STATUS_BAD_ARGUMENT;

	struct session_credentials* credentials = calloc(1u, sizeof(*credentials));
	if (credentials == NULL) return SYSCALL_STATUS_FAILED;

	yaml_parser_t parser;
	if (!yaml_parser_initialize(&parser)) {
		free(credentials);
		return SYSCALL_STATUS_FAILED;
	}
	yaml_parser_set_input_string(&parser, data, size);

	yaml_document_t document;
	bool valid = false;
	if (yaml_parser_load(&parser, &document)) {
		valid = parse_document(credentials, &document);
		yaml_document_delete(&document);
		if (valid && yaml_parser_load(&parser, &document)) {
			valid = yaml_document_get_root_node(&document) == NULL && parser.stream_end_produced;
			yaml_document_delete(&document);
		}
		else {
			valid = false;
		}
	}

	syscall_status_t status = SYSCALL_STATUS_BAD_ARGUMENT;
	if (valid) status = SYSCALL_STATUS_OK;
	else if (parser.error == YAML_MEMORY_ERROR) status = SYSCALL_STATUS_FAILED;
	yaml_parser_delete(&parser);

	if (valid) *out = credentials;
	else free(credentials);
	return status;
}

static void wipe_secret(void* data, size_t size) {
	volatile uint8_t* bytes = data;
	while (size-- != 0u) *bytes++ = 0u;
}

syscall_status_t session_credentials_verify(const struct session_credentials* credentials, cap_id_t frontend,
		identity_uid_t uid, process_id_t requester, enum session_frontend_purpose purpose) {
	if (credentials == NULL || frontend == CAP_ID_INVALID || uid == IDENTITY_ID_INVALID ||
			requester == PROCESS_PID_INVALID)
		return SYSCALL_STATUS_BAD_ARGUMENT;

	const char* hash = NULL;
	for (size_t i = 0u; i < credentials->count; i++) {
		if (credentials->entries[i].uid == uid) {
			hash = credentials->entries[i].hash;
			break;
		}
	}
	if (hash == NULL) return SYSCALL_STATUS_DENIED;

	const struct session_frontend_request request = {.purpose = purpose, .uid = uid, .requester = requester};
	struct session_frontend_response response = {0};
	syscall_result_t result = cap_call_syscall(frontend, &request, sizeof(request), &response, sizeof(response));
	syscall_status_t status = result.status;

	if (status == SYSCALL_STATUS_OK) {
		if (result.value != sizeof(response) || response.length > sizeof(response.secret))
			status = SYSCALL_STATUS_FAILED;
		else {
			int verification = argon2id_verify(hash, response.secret, response.length);
			if (verification == ARGON2_OK) status = SYSCALL_STATUS_OK;
			else if (verification == ARGON2_VERIFY_MISMATCH) status = SYSCALL_STATUS_DENIED;
			else status = SYSCALL_STATUS_FAILED;
		}
	}

	wipe_secret(&response, sizeof(response));
	return status;
}
