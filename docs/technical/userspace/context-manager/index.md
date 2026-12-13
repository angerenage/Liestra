# Context Manager

`context_manager.elf` is a userspace capability provider. It depends on the registry for public service discovery, but not on a mounted filesystem or the kernel knowing about contexts. The protocol is defined in `userspace/include/protocol/context_manager.h` and its direct-call helpers in the Context Manager client library.

The registry identity is `system/context-manager@1.0/default`. The server advertises itself with `CONTEXT_MANAGER_CLIENT_RIGHTS` (`CAP_CALL`). It creates a separate source grant with `CAP_CALL | CAP_DELEGATE`, so neither the registry nor its ordinary clients receive administrative rights. The initial administrative operations still require the direct bootstrap grants, public elevation operations are outside the current protocol.

## Bootstrap contract

The program is a boot module supervised by init immediately after the registry starts. Installing its authority in other services is deliberately deferred. Its entry point takes init's PID as its single argument, the standard runtime registry capability, and two application capabilities, in the order defined by `enum context_manager_startup_capability`:

- the full capability on the kernel root process domain;
- a Signal capability with send rights for the startup handshake.

The manager verifies that the supplied domain describes an active root. It publishes a manager grant and a separate Host environment grant directly to init. It then advertises its restricted public service, drops the temporary local advertisement grant, and sends the two administrative IDs in ready message arguments zero and one. If advertisement or ready delivery fails, startup aborts and the server withdraws any completed advertisement and unpublishes its objects. Init must verify the Signal sender against the process it started, as with registry bootstrap. The launcher is responsible for keeping these initial grants and transferring only the necessary subsets to other processes. The advertisement is also withdrawn during server cleanup.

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

Creation returns full rights on the newly created object, not on its parent. A context has immutable identity, an environment ID, an optional name, and a configurable default grant mask. This mask is metadata for later launch and policy integration, not the creator's rights or a mandatory limit on an environment administrator. Acquisition of an existing context accepts a mask within `CONTEXT_FULL_RIGHTS`. Domain acquisition delegates only the requested subset of `PROCESS_DOMAIN_FULL_RIGHTS` from the environment's retained kernel grant. It is intentionally an independent authority: a domain is not a context.

Context publication uses the precise environment grant from the authenticated call envelope as its parent, with `CAP_DERIVE` required by the kernel. No independent root grant is kept for contexts. Revoking an environment grant removes context grants derived from that branch and their descendants, without revoking context grants issued through another branch. Reducing rights does not propagate across the lifetime-only link. An ID in a request does not confer any authority: a context can be acquired by ID only within the environment addressed by the calling grant.

## Lifetime

Zero-grant events are processed on the same thread as calls. Context routing objects are conditionally unpublished when unused (no grants or admitted calls), but their metadata remains in the environment. The environment administrator can acquire the same context again. An ordinary environment is collected when its routing object is unused and none of its contexts still has a published routing object. Host is retained for the manager's lifetime. IDs do not change when a context is reacquired.

Dropping an environment or context grant is not equivalent to revoking its subtree, delegated and derived descendants survive according to the kernel capability model. Collecting an environment releases the manager's domain grant but does not terminate processes or revoke other domain grants. Domain termination is an explicit kernel operation. User/session policies that tie these lifetimes together are outside this first implementation.

Creation and acquisition validate request lengths and response capacity before mutating state. Failed publication or reply rolls back newly created objects or grants, an unsuccessful acquisition does not destroy an existing context. The server does not block waiting for a domain to terminate.

## Deferred work

Credentials (UIDs, GIDs and supplementary groups), account and session storage, elevation policy, authentication, environment-specific registry visibility and loader context propagation are not implemented. No process membership or context state is added to the kernel. Context deletion while its environment is live is also not defined in this initial protocol.
