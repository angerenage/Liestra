# Context Manager

`context_manager.elf` is a userspace capability provider. It depends on the registry for public service discovery, but not on a mounted filesystem or the kernel knowing about contexts. The protocol is defined in `userspace/include/protocol/context_manager.h` and its direct-call helpers in the Context Manager client library.

The registry identity is `system/context-manager@1.0/default`. The server advertises `CONTEXT_MANAGER_CLIENT_RIGHTS` (`CAP_CALL`) through a separate source grant with `CAP_CALL | CAP_DELEGATE`. Init receives the administrative grants at bootstrap.

The manager also advertises `system/process-inspection@1.0/default` through a dynamic Registry factory. The factory uses the Registry's delegated context proof to derive a read-only inspection grant. A Host context may inspect the root domain tree, other contexts are limited to their environment's domain tree. Domain and environment filters cannot widen that scope, and every listing requires `CAP_CALL | CAP_READ`. Pages contain process identity, state, thread count and name, process-to-context associations are not inferred. Pages are not a stable snapshot across concurrent process or domain changes.

## Bootstrap contract

Init launches the boot module after the registry starts. Its entry point takes init's PID as its single argument. In addition to the runtime registry capability, init supplies three application capabilities in the order defined by `enum context_manager_startup_capability`.

1. The kernel root process domain with `PROCESS_DOMAIN_FULL_RIGHTS`.
2. The ready Signal with `CAP_SIGNAL`.
3. The registry shadow allocator with `CAP_CALL | CAP_ALLOCATE`.

The manager verifies that the supplied domain is an active root and publishes the manager and Host environment grants to init. It allocates the Host shadow authority and advertises the public service. The ready Signal carries the manager, Host environment and Host shadow capabilities in arguments zero through two. Init verifies the sender, registers the trusted provider, creates its initial Host context and installs it as its runtime context. Later programs inherit it through their startup records unless the caller supplies another context. If startup fails, the manager unpublishes its objects. The registry retires the advertisement when its grant becomes invalid or its owner exits.

## Objects and authority

The manager, each environment and each context are distinct routing objects on one endpoint. IDs are monotonically allocated and not recycled during the provider's lifetime. Labels are optional and descriptive; they are not unique identities or authority. Host uses the existing root domain. Each additional environment gets a new child of that root. The manager retains its domain grant.

All operations require `CAP_CALL` in addition to the following rights:

| Object | Operation | Additional rights |
| --- | --- | --- |
| Manager | Create environment | `CAP_ALLOCATE` |
| Environment | Read info / list contexts | `CAP_READ` |
| Environment | Create context | `CAP_ALLOCATE`, `CAP_DERIVE` |
| Environment | Acquire existing context | `CAP_MANAGE`, `CAP_DERIVE` |
| Environment | Acquire associated domain | `CAP_MANAGE` |
| Context | Read info | `CAP_READ` |
| Context | Issue a grant under a supplied parent | `CAP_MANAGE`, `CAP_DELEGATE` |

Creation returns the new object's full grant and its shadow authority. A context has an immutable ID, an environment ID, an optional name and a default grant mask. The loader client uses this mask to select rights for the child. Direct loader callers may select another mask that their context grant allows. The child runtime installs the delegated grant from `process_startup_info`. An environment administrator can acquire a context with any mask within `CONTEXT_FULL_RIGHTS`. Domain acquisition delegates the requested subset of `PROCESS_DOMAIN_FULL_RIGHTS` from the environment's retained kernel grant.

Creation and acquisition use the environment grant from the authenticated call envelope as the parent of the context grant. Revoking that branch revokes its descendants. Rights reductions stop at a lifetime-only link. Acquisition by ID is scoped to the environment addressed by the calling grant. `CONTEXT_OP_ISSUE` uses the caller's directly delegated lifetime parent to issue ordinary context rights to a target process.

## Lifetime

The dispatcher handles zero-grant events under the same catalogue lock used for lookup and creation. Before removing a context, it calls `cap_unpublish_if_unused()` to check atomically that the routing object has no grants or admitted calls. This check also covers a grant acquired after the event was queued.

When unpublication succeeds, the manager unpublishes the shadow anchor, removes the context from its environment and decrements `environment_info.context_count`. `LIST_CONTEXTS` enumerates the remaining entries. `ACQUIRE_CONTEXT` returns `SYSCALL_STATUS_UNAVAILABLE` for an ID absent from that environment.

The Host environment lives until shutdown. The manager collects another environment when its context list is empty and its routing object has no grants or admitted calls. Collection releases the manager's domain grant. Other domain grants and running processes retain their own lifetimes. Terminating the domain requires an explicit kernel operation.

Dropping a grant preserves its delegated and derived descendants. The Identity Manager also holds a context grant for the lifetime of each [UID or GID association](../identity-manager/index.md).

Creation and acquisition validate the request size and response capacity before changing the catalogue. If publication or reply fails, the manager rolls back the objects or grants created for that call.
