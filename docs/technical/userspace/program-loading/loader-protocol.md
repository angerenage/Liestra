# Loader protocol and client library

`userspace/include/protocol/loader.h` defines protocol version 1.0-beta. The service separates preparing a process from starting it. This gives the caller a process ID for capability delegation while keeping process control inside the loader until `RUN` succeeds.

## Advertisement and rights

`advertise_loader()` in `userspace/programs/loader/src/server.c` publishes provider object `1` and advertises it as:

`exec/loader@1.0/elf64`

The provider's local root has call, delegate, and peer-delegate rights. The registry advertises only `LOADER_V1_SERVICE_CAP_RIGHTS`, currently `CAP_CALL`, to clients.

The protocol defines exact rights for file, domain, load, process, and thread grants. The server retains its self process capability and uses process grant validation to enforce those rights where callers supply capability IDs. The server publishes each load object with call and delegate rights. A client can transfer a prepared load to another process. The server records no creator PID for a prepared load and authorizes whichever process holds a valid load grant.

## LOAD

`LOADER_V1_OP_LOAD` is sent to the service object. The request contains file, process-domain, and context capabilities directly delegated by the caller to the loader process, and a process name that immediately follows the fixed structure.

`handle_load()` validates framing, the exact grant rights (`CAP_CALL | CAP_READ` for the file and `CAP_CALL | CAP_EXEC` for the domain), and the authenticated caller as the live direct delegator of both grants. The server also matches the supplied domain grant against the genuine kernel provider identified by its own self domain grant. The domain provider verifies authority when creating the process. There is no implicit fallback to the loader's domain. It then:

1. Verifies that the authenticated caller owns the live source of the loader's context grant and that the grant carries exactly `context_rights | CAP_DELEGATE`. The client helpers select the context's default mask. Direct callers may select another mask within `CONTEXT_FULL_RIGHTS` that their grant allows.
2. Calls `loader_prepare_program()` with the supplied domain. Before returning from `LOAD`, it delegates the context to the prepared process and drops the loader's intermediate grant while preserving the child's grant.
3. Uses the allocated `struct loader_loaded_program` address as the provider object ID.
4. Publishes a load capability to the authenticated caller.
5. Links the prepared state into `loaded_programs`.
6. Returns the load capability and new process ID.

If publication or reply fails, the server unpublishes the object and destroys the prepared process. There is no configured count limit. Heap, process, capability, and memory limits bound outstanding loads.

## RUN

`LOADER_V1_OP_RUN` is sent to the load object. The request contains an ordered array of capability IDs and their declared exact rights, followed by exactly `argc` NUL-terminated strings. Each noninvalid capability must be live, target the prepared process, and match its declared rights. Invalid entries must declare zero rights.

At least the four standard capability slots are required. `handle_run()` validates total size, reserved fields, and every capability record before `loader_start_program()` constructs `struct process_startup_info` and calls `process_run()`.

Immediately before calling `process_run()`, the loader verifies that the prepared process still holds the context grant with the exact rights granted during `LOAD`. If this validation fails, the process remains unstarted and the caller can cancel the load.

After the process starts, the loader:

1. Delegates its process capability to the caller with `LOADER_V1_PROCESS_CAP_RIGHTS`.
2. Delegates the returned main-thread capability with `LOADER_V1_THREAD_CAP_RIGHTS`.
3. Drops its main-thread grant.
4. Unpublishes the load object.
5. Replies with process and thread grants.
6. Drops its process grant and releases the load state after a successful reply.

The load object becomes terminal immediately before the server calls `process_run()`. A start failure or any later publication failure destroys the process. Validation and startup-record allocation failures leave the load object available for retry. Caller grants created for the process and main thread are explicitly revoked if the complete result cannot be delivered.

## CANCEL and abandonment

`LOADER_V1_OP_CANCEL` unpublishes an unstarted load object, removes it from the list, and calls `loader_discard_program()`. The operation returns no payload.

Dropping the final load grant without calling cancel generates a zero-grant lifecycle event. The server calls `cap_unpublish_if_unused()` before destroying the state. This conditional removal prevents abandonment cleanup from racing an admitted call.

## Client helpers

`userspace/programs/loader/lib/program.c` implements `program_load()`, `program_run()`, and `program_cancel()`.

`program_load()` inherits the current runtime context. `program_load_with_context()` selects a supplied context instead. Both use the caller's domain from `self` and drop the grants returned by `self`. `program_load_in_domain()` selects an explicit domain and inherits the current context. `program_load_in_domain_with_context()` accepts both grants independently. The caller retains its source grants.

The helpers:

1. Resolve and cache the selected loader advertisement.
2. Directly delegate the executable file, selected domain, and selected context to the loader owner. The context grant uses the context's default rights plus `CAP_DELEGATE`.
3. Call `LOAD`.
4. Revoke the temporary file and domain grants on every return path. On failure, they also revoke any intermediate context grant that survives.
5. Attempt `CANCEL` if cleanup failed after a successful load.

Domain membership is fixed during LOAD; the temporary grant is not required for RUN or subsequent process execution. Terminating the domain still terminates prepared and running processes in its subtree.

The loader retains the process name supplied in LOAD and prepends it to the RUN arguments in the startup record, so the child sees that name as `argv[0]`. This applies to both client helpers and direct protocol callers. `program_run()` delegates each noninvalid capability argument directly to the prepared process ID and sends the resulting ID with its exact delegated rights before calling `RUN`. If delegation or the call fails, it revokes every grant created during that attempt. Invalid slots carry zero rights. A malformed successful response also revokes those startup grants. Any complete returned thread grant is dropped, and a complete returned process grant is killed, waited, and dropped before failure is reported.

The client holds one process-global loader cache. `cap_valid()` detects a removed cached grant. Resolving a different service drops the previous cached capability. An atomic lock serializes cache validation, replacement, and the complete `LOAD` operation so another thread cannot drop the selected grant while it is in use.

Continue with [ELF preparation](elf-loading.md) or [launch paths](init-launch-paths.md).
