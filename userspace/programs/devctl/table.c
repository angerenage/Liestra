#include "table.h"

#include <inttypes.h>
#include <stdint.h>
#include <string.h>

/* The terminal displays each UTF-8 code point in one fixed-width cell. */
static size_t text_width(const char* text) {
	size_t width = 0u;
	for (const unsigned char* p = (const unsigned char*)text; *p != 0u; p++)
		if ((*p & 0xc0u) != 0x80u) width++;
	return width;
}

static void spaces(FILE* output, size_t count) {
	static const char blanks[] = "                                ";
	while (count != 0u) {
		size_t length = count < sizeof(blanks) - 1u ? count : sizeof(blanks) - 1u;
		(void)fwrite(blanks, 1u, length, output);
		count -= length;
	}
}

static void pad(FILE* output, const char* text, size_t width) {
	fputs(text, output);
	size_t used = text_width(text);
	if (used < width) spaces(output, width - used);
}

static size_t max_width(size_t width, const char* text) {
	size_t length = text_width(text);
	return length > width ? length : width;
}

const char* devctl_binding_name(enum device_manager_binding_state state) {
	switch (state) {
	case DEVICE_MANAGER_BINDING_UNBOUND:
		return "unbound";
	case DEVICE_MANAGER_BINDING_STARTING:
		return "starting";
	case DEVICE_MANAGER_BINDING_RUNNING:
		return "running";
	case DEVICE_MANAGER_BINDING_BACKOFF:
		return "backoff";
	case DEVICE_MANAGER_BINDING_WAITING_FOR_CHILDREN:
		return "waiting-for-children";
	case DEVICE_MANAGER_BINDING_WAITING_FOR_FALLBACK:
		return "waiting-for-fallback";
	case DEVICE_MANAGER_BINDING_STOPPING:
		return "stopping";
	case DEVICE_MANAGER_BINDING_STOPPED:
		return "stopped";
	case DEVICE_MANAGER_BINDING_UNSUPPORTED:
		return "unsupported";
	case DEVICE_MANAGER_BINDING_QUARANTINED:
		return "quarantined";
	default:
		return "unknown";
	}
}

void devctl_print_binding(FILE* output, enum device_manager_binding_state state, bool color) {
	const char* escape = NULL;
	if (color) {
		switch (state) {
		case DEVICE_MANAGER_BINDING_RUNNING:
			escape = "\x1b[32m";
			break;
		case DEVICE_MANAGER_BINDING_STARTING:
		case DEVICE_MANAGER_BINDING_BACKOFF:
		case DEVICE_MANAGER_BINDING_WAITING_FOR_CHILDREN:
		case DEVICE_MANAGER_BINDING_WAITING_FOR_FALLBACK:
		case DEVICE_MANAGER_BINDING_STOPPING:
			escape = "\x1b[33m";
			break;
		case DEVICE_MANAGER_BINDING_UNSUPPORTED:
		case DEVICE_MANAGER_BINDING_QUARANTINED:
			escape = "\x1b[31m";
			break;
		default:
			break;
		}
	}
	if (escape != NULL) fputs(escape, output);
	fputs(devctl_binding_name(state), output);
	if (escape != NULL) fputs("\x1b[0m", output);
}

void devctl_print_root_capabilities(FILE* output, uint32_t capabilities) {
	static const struct {
		uint32_t flag;
		const char* name;
	} names[] = {
		{DEVICE_MANAGER_DRIVER_MEMORY_ALLOCATOR, "memory_allocator"},
		{DEVICE_MANAGER_DRIVER_DMA, "dma"},
		{DEVICE_MANAGER_DRIVER_INTERRUPTS, "interrupts"},
		{DEVICE_MANAGER_DRIVER_IO_PORTS, "io_ports"},
	};
	bool printed = false;
	for (size_t i = 0u; i < sizeof(names) / sizeof(names[0]); i++) {
		if ((capabilities & names[i].flag) == 0u) continue;
		if (printed) fputs(", ", output);
		fputs(names[i].name, output);
		capabilities &= ~names[i].flag;
		printed = true;
	}
	if (capabilities != 0u) {
		if (printed) fputs(", ", output);
		fprintf(output, "unknown (0x%x)", (unsigned)capabilities);
	}
	else if (!printed) fputs("none", output);
}

void devctl_print_devices(FILE* output, const struct devctl_device_row* rows, size_t count, bool color) {
	size_t name_width = 4u, id_width = 2u, state_width = 5u;
	char id[32];
	for (size_t i = 0u; i < count; i++) {
		const struct device_manager_device_entry* entry = &rows[i].entry;
		name_width = max_width(name_width, entry->name[0] ? entry->name : "-");
		(void)snprintf(id, sizeof(id), "@%" PRIu64, entry->id);
		id_width = max_width(id_width, id);
		state_width = max_width(state_width, devctl_binding_name(entry->binding_state));
	}
	pad(output, "NAME", name_width);
	fputs("  ", output);
	pad(output, "ID", id_width);
	fputs("  ", output);
	pad(output, "STATE", state_width);
	fputs("  DRIVER\n", output);
	for (size_t i = 0u; i < count; i++) {
		const struct device_manager_device_entry* entry = &rows[i].entry;
		pad(output, entry->name[0] ? entry->name : "-", name_width);
		fputs("  ", output);
		(void)snprintf(id, sizeof(id), "@%" PRIu64, entry->id);
		pad(output, id, id_width);
		fputs("  ", output);
		devctl_print_binding(output, entry->binding_state, color);
		size_t state_length = strlen(devctl_binding_name(entry->binding_state));
		if (state_length < state_width) spaces(output, state_width - state_length);
		fputs("  ", output);
		if (entry->driver_id.catalog_generation == 0u) fputs("-\n", output);
		else {
			if (rows[i].driver_name[0] != '\0') fprintf(output, "%s ", rows[i].driver_name);
			fprintf(output, "@%" PRIu64 ":%" PRIu64 "\n", entry->driver_id.catalog_generation, entry->driver_id.index);
		}
	}
}

void devctl_print_drivers(FILE* output, const struct device_manager_driver_entry* rows, size_t count) {
	size_t width = 4u;
	for (size_t i = 0u; i < count; i++) width = max_width(width, rows[i].name);
	pad(output, "NAME", width);
	fputs("  ID\n", output);
	for (size_t i = 0u; i < count; i++) {
		pad(output, rows[i].name, width);
		fprintf(output, "  @%" PRIu64 ":%" PRIu64 "\n", rows[i].id.catalog_generation, rows[i].id.index);
	}
}
