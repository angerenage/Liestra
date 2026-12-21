#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <base/cap.h>

#include <system/capability.h>
#include <system/process.h>
#include <runtime/process_inspection.h>

#define PAGE_SIZE 32u
#define MAX_COLUMNS 16u

enum column { COLUMN_PID, COLUMN_DOMAIN, COLUMN_STATE, COLUMN_THREADS, COLUMN_TRACE, COLUMN_COMMAND };

struct options {
	bool recursive;
	bool headers;
	enum column columns[MAX_COLUMNS];
	size_t count;
};

static void usage(void) {
	(void)printf("Usage: ps [-e|-A] [-f] [-o columns] [--no-headers]\n"
				 "  -e, -A       show all processes in the authorized domain tree\n"
				 "  -f           include domain, state, thread count and trace ID\n"
				 "  -o columns   comma-separated: pid, domain, state, threads, trace, comm\n"
				 "  --no-headers omit the header row\n");
}

static bool parse_columns(const char* text, struct options* options) {
	static const struct {
		const char* name;
		enum column column;
	} fields[] = {
		{"pid", COLUMN_PID},
		{"domain", COLUMN_DOMAIN},
		{"state", COLUMN_STATE},
		{"threads", COLUMN_THREADS},
		{"trace", COLUMN_TRACE},
		{"comm", COLUMN_COMMAND},
	};
	if (text == NULL || *text == '\0') return false;
	while (*text != '\0') {
		const char* end = strchr(text, ',');
		size_t length = end == NULL ? strlen(text) : (size_t)(end - text);
		bool found = false;
		if (length == 0u || options->count == MAX_COLUMNS) return false;
		for (size_t i = 0u; i < sizeof(fields) / sizeof(fields[0]); i++) {
			if (strlen(fields[i].name) == length && memcmp(text, fields[i].name, length) == 0) {
				options->columns[options->count++] = fields[i].column;
				found = true;
				break;
			}
		}
		if (!found || (end != NULL && end[1] == '\0')) return false;
		if (end == NULL) break;
		text = end + 1;
	}
	return true;
}

static const char* state_name(enum process_state state) {
	switch (state) {
	case PROCESS_STATE_NEW:
		return "NEW";
	case PROCESS_STATE_RUNNING:
		return "RUNNING";
	case PROCESS_STATE_EXITING:
		return "EXITING";
	case PROCESS_STATE_ZOMBIE:
		return "ZOMBIE";
	default:
		return "UNKNOWN";
	}
}

static const char* const headers[] = {"PID", "DOMAIN", "STATE", "THREADS", "TRACE", "COMMAND"};

static bool format_value(
		enum column column, const struct process_domain_process_info* process, char* buffer, size_t capacity) {
	int length;
	switch (column) {
	case COLUMN_PID:
		length = snprintf(buffer, capacity, "%" PRIu64, process->pid);
		break;
	case COLUMN_DOMAIN:
		length = snprintf(buffer, capacity, "%" PRIu64, process->domain_id);
		break;
	case COLUMN_STATE:
		length = snprintf(buffer, capacity, "%s", state_name(process->state));
		break;
	case COLUMN_THREADS:
		length = snprintf(buffer, capacity, "%" PRIu64, process->thread_count);
		break;
	case COLUMN_TRACE:
		length = snprintf(buffer, capacity, "%" PRIu64, process->trace_id);
		break;
	case COLUMN_COMMAND:
		length = snprintf(buffer, capacity, "%.*s", (int)sizeof(process->name), process->name);
		break;
	default:
		return false;
	}
	return length >= 0 && (size_t)length < capacity;
}

static bool row(
		const struct options* options, const size_t widths[], const struct process_domain_process_info* process) {
	for (size_t i = 0u; i < options->count; i++) {
		if (i != 0u && putchar(' ') == EOF) return false;
		enum column column = options->columns[i];
		char value[PROCESS_DOMAIN_NAME_MAX + 1u];
		if (process != NULL && !format_value(column, process, value, sizeof(value))) return false;
		const char* text = process == NULL ? headers[column] : value;
		bool left = column == COLUMN_STATE || column == COLUMN_COMMAND;
		int width = (int)widths[i];
		int result = left && i + 1u == options->count ? printf("%s", text)
		             : left                           ? printf("%-*s", width, text)
		                                              : printf("%*s", width, text);
		if (result < 0) return false;
	}
	return putchar('\n') != EOF;
}

static void drop_self(struct self_info* self) {
	if (self->self_cap != CAP_ID_INVALID) (void)cap_drop(self->self_cap);
	if (self->address_space_cap != CAP_ID_INVALID) (void)cap_drop(self->address_space_cap);
	if (self->main_thread_cap != CAP_ID_INVALID) (void)cap_drop(self->main_thread_cap);
	if (self->domain_cap != CAP_ID_INVALID) (void)cap_drop(self->domain_cap);
}

int main(int argc, char** argv, size_t capc, const cap_id_t* capv) {
	struct options options = {.headers = true, .columns = {COLUMN_PID, COLUMN_COMMAND}, .count = 2u};
	if (argc < 0 || (argc != 0 && argv == NULL) || capc != 0u || capv != NULL) return 1;
	bool custom_format = false;
	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--help") == 0 && argc == 1) {
			usage();
			return 0;
		}
		if (strcmp(argv[i], "--all") == 0) {
			options.recursive = true;
			continue;
		}
		if (strcmp(argv[i], "--no-headers") == 0) {
			options.headers = false;
			continue;
		}
		if (argv[i][0] != '-' || argv[i][1] == '\0' || argv[i][1] == '-') {
			(void)fprintf(stderr, "ps: invalid or conflicting option: %s\n", argv[i]);
			return 1;
		}
		for (const char* option = argv[i] + 1; *option != '\0'; option++) {
			if (*option == 'e' || *option == 'A') options.recursive = true;
			else if (*option == 'f') {
				if (!custom_format) {
					options.count = 0u;
					(void)parse_columns("pid,domain,state,threads,trace,comm", &options);
				}
			}
			else if (*option == 'o') {
				const char* fields = option[1] != '\0' ? option + 1 : (++i < argc ? argv[i] : NULL);
				if (!custom_format) options.count = 0u;
				custom_format = true;
				if (!parse_columns(fields, &options)) {
					(void)fprintf(stderr, "ps: invalid column list\n");
					return 1;
				}
				break;
			}
			else {
				(void)fprintf(stderr, "ps: invalid or conflicting option: -%c\n", *option);
				return 1;
			}
		}
	}
	struct registry_service_handle service = {.capability = CAP_ID_INVALID};
	struct registry_call_result acquired = process_inspection_acquire(&service);
	if (acquired.transport_status != SYSCALL_STATUS_OK || acquired.status != REGISTRY_STATUS_OK ||
			service.capability == CAP_ID_INVALID) {
		if (service.capability != CAP_ID_INVALID) (void)cap_drop(service.capability);
		(void)fprintf(stderr, "ps: process inspection service unavailable\n");
		return 1;
	}
	struct process_domain_process_info page[PAGE_SIZE];
	struct process_domain_process_info* processes = NULL;
	size_t process_count = 0u;
	size_t process_capacity = 0u;
	size_t widths[MAX_COLUMNS];
	for (size_t i = 0u; i < options.count; i++) widths[i] = strlen(headers[options.columns[i]]);
	process_domain_id_t domain = PROCESS_DOMAIN_ID_INVALID;
	int result = 1;
	if (!options.recursive) {
		struct self_info self = {0};
		if (process_self_info(&self) != SYSCALL_STATUS_OK) goto done;
		process_id_t pid = self.pid;
		drop_self(&self);
		for (size_t offset = 0u;; offset += PAGE_SIZE) {
			size_t count = 0u;
			if (process_inspection_list(service.capability,
						PROCESS_DOMAIN_ID_INVALID,
						ENVIRONMENT_ID_INVALID,
						true,
						offset,
						page,
						PAGE_SIZE,
						&count) != SYSCALL_STATUS_OK)
				goto done;
			for (size_t i = 0u; i < count; i++)
				if (page[i].pid == pid) {
					domain = page[i].domain_id;
					break;
				}
			if (domain != PROCESS_DOMAIN_ID_INVALID || count < PAGE_SIZE || offset > SIZE_MAX - PAGE_SIZE) break;
		}
		if (domain == PROCESS_DOMAIN_ID_INVALID) goto done;
	}
	for (size_t offset = 0u;; offset += PAGE_SIZE) {
		size_t count = 0u;
		if (process_inspection_list(service.capability,
					domain,
					ENVIRONMENT_ID_INVALID,
					options.recursive,
					offset,
					page,
					PAGE_SIZE,
					&count) != SYSCALL_STATUS_OK)
			goto done;
		if (count > SIZE_MAX / sizeof(*processes) - process_count) goto done;
		if (count != 0u) {
			size_t needed = process_count + count;
			if (needed > process_capacity) {
				size_t maximum = SIZE_MAX / sizeof(*processes);
				size_t capacity = process_capacity == 0u ? PAGE_SIZE : process_capacity;
				while (capacity < needed) capacity = capacity > maximum / 2u ? maximum : capacity * 2u;
				struct process_domain_process_info* next = realloc(processes, capacity * sizeof(*processes));
				if (next == NULL) goto done;
				processes = next;
				process_capacity = capacity;
			}
			memcpy(processes + process_count, page, count * sizeof(*page));
			process_count += count;
		}
		if (count < PAGE_SIZE) break;
		if (offset > SIZE_MAX - PAGE_SIZE) goto done;
	}
	for (size_t i = 0u; i < process_count; i++) {
		for (size_t j = 0u; j < options.count; j++) {
			char value[PROCESS_DOMAIN_NAME_MAX + 1u];
			if (!format_value(options.columns[j], &processes[i], value, sizeof(value))) goto done;
			size_t length = strlen(value);
			if (length > widths[j]) widths[j] = length;
		}
	}
	if (options.headers && !row(&options, widths, NULL)) goto done;
	for (size_t i = 0u; i < process_count; i++)
		if (!row(&options, widths, &processes[i])) goto done;
	result = 0;
done:
	if (result != 0) (void)fprintf(stderr, "ps: failed to list processes\n");
	free(processes);
	(void)cap_drop(service.capability);
	return result;
}
