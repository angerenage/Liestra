#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <runtime/registry.h>

#define PAGE_SIZE 16u

static void usage(void) {
	puts("Usage: regquery browse [NAMESPACE]\n"
		 "       regquery list NAMESPACE/PROTOCOL@MAJOR.MINOR\n"
		 "Browse immediate namespaces and protocols, or list compatible services.\n"
		 "Results reflect the current context and may change during a query.");
}

static bool version(const char* text, uint32_t* out) {
	uint32_t value = 0u;
	if (*text == '\0') return false;
	for (; *text != '\0'; text++) {
		if (*text < '0' || *text > '9') return false;
		uint32_t digit = (uint32_t)(*text - '0');
		if (value > (UINT32_MAX - digit) / 10u) return false;
		value = value * 10u + digit;
	}
	*out = value;
	return true;
}

static const char* status_name(enum registry_status status) {
	switch (status) {
	case REGISTRY_STATUS_OK:
		return "ok";
	case REGISTRY_STATUS_INVALID_ARGUMENT:
		return "invalid argument";
	case REGISTRY_STATUS_NOT_FOUND:
		return "not found";
	case REGISTRY_STATUS_CONFLICT:
		return "conflict";
	case REGISTRY_STATUS_DENIED:
		return "denied";
	case REGISTRY_STATUS_NO_MEMORY:
		return "out of memory";
	case REGISTRY_STATUS_DELIVERY_FAILED:
		return "delivery failed";
	case REGISTRY_STATUS_RESOURCE_FAILURE:
		return "resource failure";
	case REGISTRY_STATUS_TRANSPORT_ERROR:
		return "transport error";
	default:
		return "unknown";
	}
}

static bool check(struct registry_call_result result) {
	if (result.status == REGISTRY_STATUS_OK && result.transport_status == SYSCALL_STATUS_OK) return true;
	fprintf(stderr,
			"regquery: registry request failed: %s (status %u, transport %u)\n",
			status_name(result.status),
			(unsigned)result.status,
			(unsigned)result.transport_status);
	return false;
}

static int browse(const char* path) {
	struct registry_browse_entry entries[PAGE_SIZE];
	uint64_t offset = 0u, expected = 0u;
	for (;;) {
		uint64_t returned, total;
		if (!check(registry_browse(path, offset, PAGE_SIZE, entries, &returned, &total))) return 1;
		if (offset != 0u && total != expected) {
			fprintf(stderr, "regquery: registry changed during browse; retry the query\n");
			return 1;
		}
		expected = total;
		for (uint64_t i = 0; i < returned; i++) {
			if (entries[i].kind == REGISTRY_BROWSE_NAMESPACE)
				printf("%s%s%s/\n", path, *path ? "/" : "", entries[i].name);
			else if (entries[i].kind == REGISTRY_BROWSE_PROTOCOL)
				printf("%s%s%s@%" PRIu32 ".%" PRIu32 "\n",
						path,
						*path ? "/" : "",
						entries[i].name,
						entries[i].major,
						entries[i].minor);
		}
		offset += returned;
		if (offset >= total) return 0;
		if (returned == 0u) {
			fprintf(stderr, "regquery: incomplete browse response\n");
			return 1;
		}
	}
}

static void print_rights(cap_rights_t rights) {
	static const struct {
		cap_rights_t bit;
		const char* name;
	} names[] = {
		{CAP_READ, "read"},
		{CAP_WRITE, "write"},
		{CAP_EXEC, "exec"},
		{CAP_MAP, "map"},
		{CAP_CALL, "call"},
		{CAP_WAIT, "wait"},
		{CAP_SIGNAL, "signal"},
		{CAP_ALLOCATE, "allocate"},
		{CAP_DESTROY, "destroy"},
		{CAP_DELEGATE, "delegate"},
		{CAP_DERIVE, "derive"},
		{CAP_REVOKE, "revoke"},
		{CAP_MANAGE, "manage"},
		{CAP_DELEGATE_PEER, "delegate-peer"},
	};
	bool printed = false;
	for (size_t i = 0u; i < sizeof(names) / sizeof(names[0]); i++) {
		if ((rights & names[i].bit) == 0u) continue;
		printf("%s%s", printed ? "," : "", names[i].name);
		rights &= ~names[i].bit;
		printed = true;
	}
	if (rights != 0u) printf("%sunknown(0x%" PRIx64 ")", printed ? "," : "", (uint64_t)rights);
	else if (!printed) printf("none");
}

static int list(const struct registry_protocol_query* query) {
	struct registry_service_info entries[PAGE_SIZE];
	uint64_t offset = 0u, expected = 0u;
	for (;;) {
		uint64_t returned, total;
		if (!check(registry_enumerate(query, offset, PAGE_SIZE, entries, &returned, &total))) return 1;
		if (offset != 0u && total != expected) {
			fprintf(stderr, "regquery: registry changed during listing; retry the query\n");
			return 1;
		}
		expected = total;
		for (uint64_t i = 0; i < returned; i++) {
			printf("%s/%s@%" PRIu32 ".%" PRIu32 "/%s rights=",
					entries[i].selector.namespace_path,
					entries[i].selector.protocol,
					entries[i].selector.major,
					entries[i].selector.minor,
					entries[i].selector.service);
			print_rights(entries[i].rights);
			putchar('\n');
		}
		offset += returned;
		if (offset >= total) return 0;
		if (returned == 0u) {
			fprintf(stderr, "regquery: incomplete enumeration response\n");
			return 1;
		}
	}
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	if (argc < 1 || argv == NULL || capc != 0u || capv != NULL) return 1;
	if (argc == 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
		usage();
		return 0;
	}
	if (argc >= 2 && strcmp(argv[1], "browse") == 0 && argc <= 3) return browse(argc == 3 ? argv[2] : "");
	if (argc == 3 && strcmp(argv[1], "list") == 0) {
		struct registry_protocol_query query = {0};
		const char* slash = strrchr(argv[2], '/');
		const char* at = strrchr(argv[2], '@');
		const char* dot = at == NULL ? NULL : strchr(at + 1, '.');
		if (slash != NULL && at != NULL && dot != NULL && slash < at && slash != argv[2] && at != slash + 1 &&
				(size_t)(slash - argv[2]) <= REGISTRY_NAMESPACE_PATH_MAX &&
				(size_t)(at - slash - 1) <= REGISTRY_NAME_MAX && dot > at + 1 && (size_t)(dot - at - 1) <= 10u) {
			char major[11];
			size_t major_length = (size_t)(dot - at - 1);
			memcpy(major, at + 1, major_length);
			major[major_length] = '\0';
			if (version(major, &query.major) && version(dot + 1, &query.minor)) {
				memcpy(query.namespace_path, argv[2], (size_t)(slash - argv[2]));
				memcpy(query.protocol, slash + 1, (size_t)(at - slash - 1));
				return list(&query);
			}
		}
		fprintf(stderr, "regquery: expected NAMESPACE/PROTOCOL@MAJOR.MINOR\n");
		return 1;
	}
	usage();
	return 1;
}
