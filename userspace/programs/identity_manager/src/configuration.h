#pragma once

#include <base/syscall.h>

#include "policy.h"

/* Check that a path is normalized and relative to the VFS root. */
bool identity_configuration_path_valid(const char* path);

/* Parse a complete in-memory policy without dependencies. */
syscall_status_t identity_configuration_parse(const uint8_t* data, size_t size, struct identity_policy** out);

/* Read one file from the VFS root into an allocated buffer. */
syscall_status_t identity_configuration_read_file(const char* path, uint8_t** data, size_t* size);

/* Load a policy and its dependencies. */
syscall_status_t identity_configuration_load(const char* path, struct identity_policy** out);
