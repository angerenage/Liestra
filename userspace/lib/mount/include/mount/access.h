#pragma once

#include <stdbool.h>

#include <base/cap.h>

#include <runtime/filesystem.h>
#include <runtime/registry.h>

struct mount_access {
	cap_id_t context;
	struct registry_service_handle admin;
};

/* Acquire the mount context and VFS administration service. */
bool mount_access_open(const char* program, struct mount_access* access);
void mount_access_close(struct mount_access* access);
bool mount_registry_ok(struct registry_call_result result);
const char* mount_filesystem_error(struct filesystem_call_result result);
