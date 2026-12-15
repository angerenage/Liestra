#pragma once

#include <protocol/vfs_admin.h>
#include <runtime/filesystem.h>

/* Mount a delegated raw root at an existing or synthetic absolute directory. */
struct filesystem_call_result vfs_directory_mount(
		cap_id_t vfs_cap, const void* path, size_t path_size, cap_id_t fs_root_cap, uint32_t flags);

/* Atomically replace the raw filesystem covering exactly one absolute path. */
struct filesystem_call_result vfs_directory_replace_mount(
		cap_id_t vfs_cap, const void* path, size_t path_size, cap_id_t fs_root_cap, uint32_t flags);

/* Unmount the raw filesystem covering exactly one absolute path. */
struct filesystem_call_result vfs_directory_unmount(cap_id_t vfs_cap, const void* path, size_t path_size);

/* Atomically replace / and retain a delegated boot directory at /boot. */
struct filesystem_call_result vfs_replace_root(
		cap_id_t vfs_cap, cap_id_t root_cap, uint32_t root_flags, cap_id_t boot_cap);
