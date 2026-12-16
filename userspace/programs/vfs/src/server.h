#pragma once

#include <base/cap.h>

/* Advertise the VFS services and serve their calls. */
int vfs_server_run(cap_id_t mount_context);
