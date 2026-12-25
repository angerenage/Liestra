#pragma once

/*
 * Device-manager control protocol.
 *
 * The device-manager control service provides a privileged interface for
 * inspecting and replacing the active device catalog. It is advertised in
 * the device-admin context, whose group policy controls access. Listing and
 * driver information require CAP_CALL | CAP_READ, device rights appear below.
 *
 * For inspection and device administration, transport errors have no payload,
 * domain errors return only the fixed response with all fields except status
 * zero. An undersized fixed response buffer is a transport BAD_ARGUMENT error.
 * Reserved fields are zero. Fixed names are NUL-terminated UTF-8 with unused
 * bytes zeroed, optional names may be empty. Strings are never truncated.
 *
 * Current specification version: 1.0-beta
 */

#include <stdint.h>

#include <base/cap.h>

/* Registry identity and version of the device-manager control service. */
#define DEVICE_MANAGER_NAMESPACE "system"
#define DEVICE_MANAGER_PROTOCOL_NAME "device-manager-control"
#define DEVICE_MANAGER_SERVICE_NAME "default"

/* Maximum byte lengths, excluding a terminating NUL. */
#define DEVICE_NAME_MAX 255u
#define DEVICE_IDENTIFIER_MAX 63u
#define DRIVER_NAME_MAX 63u

/* Rights for inspecting and administering the catalog. */
#define DEVICE_MANAGER_CLIENT_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ))
#define DEVICE_MANAGER_CONTROL_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_WRITE))

/* Operations accepted by the device-manager control service. */
enum device_manager_op {
	DEVICE_MANAGER_OP_CATALOG_INFO = 0u,
	DEVICE_MANAGER_OP_UPDATE_CATALOG,
	DEVICE_MANAGER_OP_LIST_DEVICES,
	DEVICE_MANAGER_OP_ACQUIRE_DEVICE,
	DEVICE_MANAGER_OP_LIST_DRIVERS,
	DEVICE_MANAGER_OP_GET_DRIVER,
};

/* Common operation header for device-manager control requests. */
struct device_manager_request_header {
	enum device_manager_op op;
};

/* Request the active catalog generation and declaration count. */
struct device_manager_catalog_info_request {
	struct device_manager_request_header header;
};

/* Metadata identifying one successfully activated catalog. */
struct device_manager_catalog_info {
	uint64_t generation;
	uint64_t driver_count;
};

/* Detailed outcome of parsing and activating a replacement catalog. */
enum device_manager_catalog_update_status {
	DEVICE_MANAGER_CATALOG_UPDATE_OK = 0u,
	DEVICE_MANAGER_CATALOG_UPDATE_IO_ERROR,
	DEVICE_MANAGER_CATALOG_UPDATE_YAML_ERROR,
	DEVICE_MANAGER_CATALOG_UPDATE_INVALID,
	DEVICE_MANAGER_CATALOG_UPDATE_NO_MEMORY,
};

/* Replace the catalog from the absolute VFS path following this header. */
struct device_manager_update_catalog_request {
	struct device_manager_request_header header;
	uint32_t path_size;
	uint32_t reserved;
	uint8_t path[];
};

/* Catalog result and metadata; metadata changes only after successful activation. */
struct device_manager_update_catalog_response {
	enum device_manager_catalog_update_status status;
	uint32_t reserved;
	struct device_manager_catalog_info catalog;
};

enum device_manager_status {
	DEVICE_MANAGER_STATUS_OK = 0u,
	DEVICE_MANAGER_STATUS_NOT_FOUND,
	DEVICE_MANAGER_STATUS_STALE_CATALOG,
	DEVICE_MANAGER_STATUS_STALE_BINDING,
	DEVICE_MANAGER_STATUS_INVALID_STATE,
	DEVICE_MANAGER_STATUS_NOT_COMPATIBLE,
	DEVICE_MANAGER_STATUS_BUFFER_TOO_SMALL,
	DEVICE_MANAGER_STATUS_FAILED,
};

/* Device IDs are not capabilities and are unique for one manager lifetime, zero denotes no device. */
#define DEVICE_MANAGER_DEVICE_ID_NONE 0u

/* Driver IDs identify active or retained declarations for one manager lifetime, generation zero means no driver. */
struct device_manager_driver_id {
	uint64_t catalog_generation;
	uint64_t index;
};

/* Public states describe a binding, not whether the driver is ready. */
enum device_manager_binding_state {
	DEVICE_MANAGER_BINDING_UNBOUND = 0u,
	DEVICE_MANAGER_BINDING_STARTING,
	DEVICE_MANAGER_BINDING_RUNNING,
	DEVICE_MANAGER_BINDING_BACKOFF,
	DEVICE_MANAGER_BINDING_WAITING_FOR_CHILDREN,
	DEVICE_MANAGER_BINDING_WAITING_FOR_FALLBACK,
	DEVICE_MANAGER_BINDING_STOPPING,
	DEVICE_MANAGER_BINDING_STOPPED,
	DEVICE_MANAGER_BINDING_UNSUPPORTED,
	DEVICE_MANAGER_BINDING_QUARANTINED,
};

enum device_manager_driver_capability {
	DEVICE_MANAGER_DRIVER_MEMORY_ALLOCATOR = 1u << 0u,
	DEVICE_MANAGER_DRIVER_DMA = 1u << 1u,
	DEVICE_MANAGER_DRIVER_INTERRUPTS = 1u << 2u,
	DEVICE_MANAGER_DRIVER_IO_PORTS = 1u << 3u,
};

/* Order and total may change between calls, so pagination is not a stable snapshot.
 * Acquisition returns NOT_FOUND if a listed device has since been removed. */
struct device_manager_list_devices_request {
	struct device_manager_request_header header;
	uint32_t reserved;
	uint64_t offset;
	uint64_t length;
};

struct device_manager_device_entry {
	uint64_t id;
	uint64_t parent_id;
	struct device_manager_driver_id driver_id;
	uint64_t binding_generation;
	uint64_t process_id;
	enum device_manager_binding_state binding_state;
	uint32_t restart_count;
	char name[DEVICE_NAME_MAX + 1u];
};

struct device_manager_list_devices_response {
	enum device_manager_status status;
	uint32_t reserved;
	uint64_t total;
	uint64_t count;
	struct device_manager_device_entry entries[];
};

/* List active drivers in catalog order. Restart if CATALOG_INFO's generation changes. */
struct device_manager_list_drivers_request {
	struct device_manager_request_header header;
	uint32_t reserved;
	uint64_t catalog_generation;
	uint64_t offset;
	uint64_t length;
};

struct device_manager_driver_entry {
	struct device_manager_driver_id id;
	uint32_t root_capabilities; /* Bitwise combination of driver capabilities. */
	uint32_t reserved;
	char name[DRIVER_NAME_MAX + 1u];
};

struct device_manager_list_drivers_response {
	enum device_manager_status status;
	uint32_t reserved;
	uint64_t total;
	uint64_t count;
	struct device_manager_driver_entry entries[];
};

/* Acquire a caller-owned administration capability, separate from the driver's
 * device capability. Requested rights must include CAP_CALL, may include READ,
 * WRITE and DELEGATE, and must be held by the manager grant. DELEGATE permits
 * sharing or attenuation. Removing the device withdraws its object. */
#define DEVICE_MANAGER_DEVICE_READ_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ))
#define DEVICE_MANAGER_DEVICE_ADMIN_RIGHTS ((cap_rights_t)(CAP_CALL | CAP_READ | CAP_WRITE))
#define DEVICE_MANAGER_DEVICE_SHAREABLE_ADMIN_RIGHTS ((cap_rights_t)(DEVICE_MANAGER_DEVICE_ADMIN_RIGHTS | CAP_DELEGATE))

struct device_manager_acquire_device_request {
	struct device_manager_request_header header;
	cap_rights_t rights;
	uint64_t device_id;
};

struct device_manager_acquire_device_response {
	enum device_manager_status status;
	uint32_t reserved;
	cap_id_t capability;
};

/* Operations on a per-device administration capability. INFO requires
 * CAP_CALL | CAP_READ; the driver actions require CAP_CALL | CAP_WRITE. */
enum device_manager_device_op {
	DEVICE_MANAGER_DEVICE_OP_INFO = 0u,
	DEVICE_MANAGER_DEVICE_OP_SKIP_DRIVER,
	DEVICE_MANAGER_DEVICE_OP_RESTART_DRIVER,
	DEVICE_MANAGER_DEVICE_OP_SELECT_DRIVER,
};

struct device_manager_device_request_header {
	enum device_manager_device_op op;
};

struct device_manager_device_info_request {
	struct device_manager_device_request_header header;
};

/* A missing driver, binding, parent, or process is represented by zero.
 * GET_DRIVER can inspect selected drivers from retired catalogs. */
struct device_manager_device_info_response {
	enum device_manager_status status;
	enum device_manager_binding_state binding_state;
	uint64_t id;
	uint64_t parent_id;
	uint64_t binding_generation;
	uint64_t process_id;
	struct device_manager_driver_id driver_id;
	uint32_t restart_count;
	char name[DEVICE_NAME_MAX + 1u];
};

/* GET_DRIVER accepts IDs from active or retained retired catalogs. */
struct device_manager_get_driver_request {
	struct device_manager_request_header header;
	uint32_t reserved;
	struct device_manager_driver_id driver_id;
};

/* The executable path follows without a NUL. root_capabilities is a bitmask.
 * BUFFER_TOO_SMALL can also mean the response exceeds the transport limit. */
struct device_manager_get_driver_response {
	enum device_manager_status status;
	uint32_t root_capabilities;
	uint32_t executable_size;
	char name[DRIVER_NAME_MAX + 1u];
	uint8_t executable[];
};

/* Actions are asynchronous: OK means accepted. The INFO binding generation
 * guards against stale requests, use zero without a binding. Old children are
 * removed before replacement. Actions do not disable drivers and return
 * INVALID_STATE during firmware root construction. */

/* Stop and reject the current driver, then try the next match. If none remains,
 * enter UNSUPPORTED until explicit selection or a catalog update. */
struct device_manager_device_skip_driver_request {
	struct device_manager_device_request_header header;
	uint32_t reserved;
	uint64_t binding_generation;
};

/* Restart the selected driver without consuming or resetting automatic retries. */
struct device_manager_device_restart_driver_request {
	struct device_manager_device_request_header header;
	uint32_t reserved;
	uint64_t binding_generation;
};

/* Stop the current driver and select a matching driver, including a retired
 * declaration. Clear its rejection and launch quarantine and reset retries,
 * failures use normal backoff and fallback. Teardown quarantine must be resolved
 * before another launch. */
struct device_manager_device_select_driver_request {
	struct device_manager_device_request_header header;
	uint32_t reserved;
	uint64_t binding_generation;
	struct device_manager_driver_id driver_id;
};

/* All driver actions return this response. */
struct device_manager_device_action_response {
	enum device_manager_status status;
	uint32_t reserved;
};
