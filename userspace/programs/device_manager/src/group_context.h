#pragma once

#include <stdbool.h>
#include <stddef.h>

#include <base/cap.h>

#include "driver.h"

/* Acquire group contexts for a driver, filling the provided array with valid capabilities or CAP_ID_INVALID. */
void dm_acquire_group_contexts(const struct dm_driver* driver, cap_id_t group_caps[]);

/* Release group contexts previously acquired, dropping capabilities and clearing the array. */
void dm_release_group_contexts(cap_id_t group_caps[], size_t count);

/* Check the loader's wire and process startup size limits. */
bool dm_group_contexts_fit_startup(size_t count);
