#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <protocol/device_manager_control.h>
#include <system/process.h>

#include <criterion/criterion.h>

#include "../src/driver.h"

bool vfs_absolute_path_valid(const void* path, size_t size) {
	return path != NULL && size != 0u && ((const char*)path)[0] == '/';
}

syscall_status_t cap_drop(cap_id_t cap) {
	(void)cap;
	return SYSCALL_STATUS_OK;
}

syscall_status_t process_validate_capability(
		cap_id_t process_cap, cap_id_t capability, cap_rights_t rights, bool* out_valid) {
	(void)process_cap;
	(void)capability;
	(void)rights;
	(void)out_valid;
	return SYSCALL_STATUS_FAILED;
}

static enum dm_driver_catalog_status load_named(
		const char* name, const char* groups, struct dm_driver_catalog* catalog) {
	char path[] = "/tmp/liestra-catalog-XXXXXX";
	int fd = mkstemp(path);
	cr_assert_geq(fd, 0);
	FILE* file = fdopen(fd, "w");
	cr_assert_not_null(file);
	fprintf(file,
			"format_version: 1\ndrivers:\n  %s:\n    executable: /bin/example.elf\n"
			"    compatible_ids: [example]\n    context_groups: %s\n",
			name,
			groups);
	cr_assert_eq(fclose(file), 0);
	enum dm_driver_catalog_status status = dm_driver_catalog_load(catalog, path);
	(void)unlink(path);
	return status;
}

static enum dm_driver_catalog_status load(const char* groups, struct dm_driver_catalog* catalog) {
	return load_named("example", groups, catalog);
}

Test(device_manager_catalog, validates_driver_name_length_and_syntax) {
	char name[DRIVER_NAME_MAX + 2u];
	memset(name, 'a', sizeof(name));
	name[DRIVER_NAME_MAX] = '\0';
	struct dm_driver_catalog catalog = {0};
	cr_assert_eq(load_named(name, "[]", &catalog), DM_DRIVER_CATALOG_OK);
	dm_driver_catalog_deinit(&catalog);
	name[DRIVER_NAME_MAX] = 'a';
	name[DRIVER_NAME_MAX + 1u] = '\0';
	cr_assert_eq(load_named(name, "[]", &catalog), DM_DRIVER_CATALOG_INVALID);
	cr_assert_eq(load_named("Bad_name", "[]", &catalog), DM_DRIVER_CATALOG_INVALID);
}

Test(device_manager_catalog, accepts_ordered_group_contexts) {
	struct dm_driver_catalog catalog = {0};
	cr_assert_eq(load("[mount, hardware]", &catalog), DM_DRIVER_CATALOG_OK);
	cr_assert_eq(catalog.drivers->context_group_count, 2u);
	cr_assert_str_eq(catalog.drivers->context_groups[0], "mount");
	cr_assert_str_eq(catalog.drivers->context_groups[1], "hardware");
	dm_driver_catalog_deinit(&catalog);
}

Test(device_manager_catalog, rejects_duplicate_and_invalid_group_names) {
	struct dm_driver_catalog catalog = {0};
	cr_assert_eq(load("[mount, mount]", &catalog), DM_DRIVER_CATALOG_INVALID);
	cr_assert_eq(load("['bad name']", &catalog), DM_DRIVER_CATALOG_INVALID);
	cr_assert_eq(load("mount", &catalog), DM_DRIVER_CATALOG_INVALID);
	cr_assert_null(catalog.drivers);
}

Test(device_manager_catalog, accepts_group_lists_larger_than_the_old_limit) {
	char groups[1024] = "[";
	for (unsigned i = 0u; i < 40u; i++) {
		char name[24];
		snprintf(name, sizeof(name), "%sgroup%u", i == 0u ? "" : ", ", i);
		strcat(groups, name);
	}
	strcat(groups, "]");
	struct dm_driver_catalog catalog = {0};
	cr_assert_eq(load(groups, &catalog), DM_DRIVER_CATALOG_OK);
	cr_assert_eq(catalog.drivers->context_group_count, 40u);
	cr_assert_str_eq(catalog.drivers->context_groups[0], "group0");
	cr_assert_str_eq(catalog.drivers->context_groups[39], "group39");
	dm_driver_catalog_deinit(&catalog);
}
