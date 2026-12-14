#pragma once

#include <base/syscall.h>

#include "policy.h"

/* Parses and validates one complete identity-policy YAML document. */
syscall_status_t identity_configuration_parse(const uint8_t* data, size_t size, struct identity_policy** out);

/* Loads and parses identities.yaml from a trusted configuration directory. */
syscall_status_t identity_configuration_load(cap_id_t directory, struct identity_policy** out);
