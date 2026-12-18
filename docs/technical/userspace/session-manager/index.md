# Session Manager

`session_manager.elf` is a standalone provider for one environment. Its protocol is in `userspace/include/protocol/session_manager.h`, and its client helpers are in `userspace/programs/session_manager/include/runtime/session_manager.h`. The build includes the binary in the root image. Nothing starts or provisions it automatically: Init, the Identity Manager, terminal and login frontends are unchanged.

## Bootstrap contract

A trusted launcher starts the manager with three arguments: the launcher PID, the Context Manager PID, and the credential catalogue path relative to the VFS root. It supplies these application capabilities, in the order of `session_manager_startup_capability`:

1. A direct `CAP_CALL` delegation of a trusted Context Manager provider reference.
2. A direct environment grant from that provider with exactly `SESSION_STARTUP_ENVIRONMENT_RIGHTS` (`CAP_CALL | CAP_READ | CAP_ALLOCATE | CAP_DERIVE`).
3. A direct grant for that environment's process domain with exactly `SESSION_STARTUP_DOMAIN_RIGHTS` (`CAP_CALL | CAP_READ | CAP_ALLOCATE`).
4. A direct Identity Manager BINDER grant with exactly `IDENTITY_BINDER_RIGHTS`.
5. A direct ready Signal with exactly `CAP_SIGNAL`.

The manager checks the delegation, provider, environment ID, domain ID and identity namespace. The launcher must obtain the Context Manager PID from its trusted bootstrap relationship, and must provision both managers for the same environment. The ready signal carries the full manager grant and environment ID in arguments zero and one, its sender identifies the Session Manager PID. Failure sends an invalid grant and environment. The manager advertises `system/session-manager@1.0/default` with only `SESSION_MANAGER_CLIENT_RIGHTS`, the launcher retains the full grant and decides which trusted openers get `CAP_EXEC` and which administrators can list sessions.

The launcher must provide sufficient heap and private access to the catalogue, and supervise the process. The packaged `etc/session_credentials.yaml` catalogue is empty, so it cannot authenticate any account until provisioned. This component does not change filesystem access control. Place the catalogue on storage whose access is restricted by the surrounding deployment before starting the service, the YAML contains password verifiers, which must not be readable by untrusted applications. The catalogue is loaded once at startup. Updating it requires restarting this standalone service.

## Protocol and lifecycle

All calls require `CAP_CALL` plus the indicated right:

| Object | Operation | Additional right |
| --- | --- | --- |
| Manager | OPEN | `CAP_EXEC` |
| Manager | LIST_SESSIONS | `CAP_READ` |
| Manager | AUTHENTICATE | `CAP_MANAGE` |
| Session | GET_INFO | `CAP_READ` |
| Session | CLOSE | `CAP_DESTROY` |

OPEN names a UID and transfers a directly delegated frontend capability. The opener is trusted to select that frontend. After the frontend supplies a password and the manager verifies it, the manager creates a context, binds its UID through BINDER, and obtains an opaque UID authorization through AUTHORIZE. The session grant is published beneath that authorization. An ordinary context grant is issued to the opener through `CONTEXT_OP_ISSUE` beneath that particular session grant. The manager also creates a child of the environment domain and returns session, context and domain grants together. The returned domain grant has `SESSION_DOMAIN_RIGHTS`: `CAP_CALL | CAP_READ | CAP_EXEC | CAP_DELEGATE`. It has no allocation, destruction, revocation or administrative rights.

The session object includes `CAP_DERIVE` and `CAP_DELEGATE` so that the manager can attach the context's lifetime to it, neither grants administrative rights to the context. Dropping a capability preserves descendants, as elsewhere in the capability system. A full session or upstream UID authorization revocation invalidates the session and its ordinary context. The manager observes the lifecycle event and also checks session guards during subsequent requests. It unpublishes the session, withdraws the independently delegated domain branch, terminates the child domain and revokes its administrative context proof. Revoking the proof causes Identity Manager to release the UID association using its existing lifecycle handling.

CLOSE returns success after those teardown requests complete. If a teardown operation fails, CLOSE returns failure, the session is no longer available, and the manager retains the necessary authority for a bounded retry worker. Failed OPEN replies and partial creation failures follow the same teardown path. A process-domain termination is asynchronous: success means termination was requested, not that every process has already exited. The manager does not wait on a domain from within that domain. A launcher must supervise the service and its environment, abrupt manager death can leave independently rooted kernel domain grants/processes requiring supervisor cleanup.

LIST_SESSIONS returns pages of `session_info` in unspecified order. Pagination is not a stable snapshot. Session and environment IDs are labels, not authority. There are at most 256 active, pending, or retained-cleanup sessions.

## Authentication frontend

The frontend is a capability provider trusted by the opener. It must accept the request in `session_frontend_request`, authenticate the caller as the provisioned Session Manager PID, and return a `session_frontend_response` directly to the manager. The request carries the target UID, requesting PID and whether the prompt is for OPEN or AUTHENTICATE. The response carries a length and up to 256 raw password bytes. A cancelled prompt is an error reply. Frontends should not disclose the password to the requesting application or any other service. The Identity Manager receives only a UID and context proof, never the password or its hash.

For OPEN, `session_open()` delegates a `CAP_CALL` frontend proof directly to the manager and retracts it on failure. The manager holds that frontend for the life of the resulting session. An application calls AUTHENTICATE with the target UID and no credentials. The manager finds the calling PID in the process subtree of an active session and asks that session's frontend, it does not create another session or change the caller's context. Callers outside every session are denied, even if they hold `CAP_MANAGE`. Membership searches are bounded to 4096 processes per session, a larger or changing process list can cause a denial. Domain membership is immutable for a process and the kernel authenticates the caller PID. The manager rechecks the session before completing authentication. As with other capability calls, an external revocation can race an already-admitted reply.

OPEN and AUTHENTICATE run on at most four workers, including the potentially blocking frontend and password calculation. Saturated requests return `UNAVAILABLE`. A separate single worker retries failed teardown. A frontend that never replies can occupy an authentication worker until it replies or the process exits, so frontends must implement their own cancellation and availability policy.

## Credential catalogue

The credential file is separate from the Identity Manager's identity catalogue. It is a single YAML document with no includes. It must contain `format_version: 1` and a `credentials` sequence, with one `uid` and one `argon2id` PHC string per entry. For example, placeholders below must be replaced with a generated salt and hash:

```yaml
format_version: 1

credentials:
  - uid: 1000
    argon2id: '$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>'
```

Generate verifiers with an established Argon2id tool using a fresh random salt for each password. The manager uses the upstream Argon2 reference implementation, release 20190702, without its internal threading. It accepts version 19, 19,456-65,536 KiB of memory, 2-6 iterations, 1-4 lanes, and salts and tags of at least 16 bytes. These limits prevent a catalogue from requesting unbounded verification work. Up to 256 unique UIDs and a 1 MiB file are accepted. Duplicate or unknown fields, duplicate UIDs, malformed encodings, unsupported parameters and multiple YAML documents are rejected. The callback buffer is explicitly cleared after verification, and the reference implementation clears its working memory.
