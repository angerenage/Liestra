# Session Manager

`session_manager.elf` provides sessions for one environment. Its protocol is in `userspace/include/protocol/session_manager.h`, and its client helpers are in `userspace/programs/session_manager/include/runtime/session_manager.h`. Init starts and supervises the host instance after the persistent root and complete identity catalogue are ready. It then starts the terminal login frontend, which opens a session before launching the interactive shell.

## Bootstrap contract

A trusted launcher starts the manager with three arguments: the launcher PID, the Context Manager PID, and the credential catalogue path relative to the VFS root. It supplies these application capabilities, in the order of `session_manager_startup_capability`:

1. A direct `CAP_CALL` delegation of a trusted Context Manager provider reference.
2. A direct environment grant from that provider with exactly `SESSION_STARTUP_ENVIRONMENT_RIGHTS` (`CAP_CALL | CAP_READ | CAP_ALLOCATE | CAP_DERIVE`).
3. A direct grant for a dedicated child of the environment's process domain with exactly `SESSION_STARTUP_DOMAIN_RIGHTS` (`CAP_CALL | CAP_READ | CAP_ALLOCATE`).
4. A direct Identity Manager BINDER grant with exactly `IDENTITY_BINDER_RIGHTS`.
5. A direct ready Signal with exactly `CAP_SIGNAL`.

The manager checks the delegation, provider, environment ID, domain parent and state, and identity namespace. It learns the Identity Manager PID from the provisioned binder. The ready signal carries the full manager grant and environment ID in arguments zero and one, and its sender identifies the Session Manager PID. Failure sends an invalid grant and environment. Init checks the sender, payload, environment and manager grant before directly delegating `CAP_CALL | CAP_MANAGE` to the Identity Manager. The manager advertises `system/session-manager@1.0/default` with only `SESSION_MANAGER_CLIENT_RIGHTS` (`CAP_CALL | CAP_DELEGATE`),discovery does not grant authentication, session opening or listing rights.

The packaged `etc/session_credentials.yaml` supplies default credentials for the `liestra` user (UID 1000), with password `liestra`.

This component does not change filesystem access control. The YAML contains password verifiers and requires storage whose access is restricted by the surrounding deployment. The catalogue is loaded once at startup, updating it requires restarting the service.

## Protocol and lifecycle

All calls require `CAP_CALL` plus the indicated right:

| Object | Operation | Additional right |
| --- | --- | --- |
| Manager | OPEN | `CAP_EXEC` |
| Manager | LIST_SESSIONS | `CAP_READ` |
| Manager | AUTHENTICATE | `CAP_MANAGE` |
| Session | GET_INFO | `CAP_READ` |
| Session | CLOSE | `CAP_DESTROY` |

OPEN names a UID and transfers a directly delegated frontend capability. The opener is trusted to select that frontend. After the frontend supplies a password and the manager verifies it, the manager creates a context, binds its UID through BINDER, and obtains an opaque UID authorization through AUTHORIZE. It publishes an internal SESSION anchor beneath that authorization and delegates a restricted session grant to the opener. An ordinary context grant is issued through `CONTEXT_OP_ISSUE` beneath the internal anchor. The manager also creates a child of the dedicated sessions domain and returns session, context and domain grants together. The returned domain grant has `SESSION_DOMAIN_RIGHTS`: `CAP_CALL | CAP_READ | CAP_EXEC | CAP_DELEGATE`. It has no allocation, destruction, revocation or administrative rights.

The internal anchor has derivation and revocation rights, the returned session grant has only call, read, destroy and delegation rights. Dropping a capability preserves descendants, as elsewhere in the capability system. Revoking the internal anchor or its upstream UID authorization invalidates the session and its ordinary context. The manager observes lifecycle events and checks session guards during subsequent requests. A monitor also checks for revoked sessions and dead frontends every 100 ms. It unpublishes the session, withdraws the independently delegated domain branch, terminates the child domain and revokes its administrative context proof. Revoking the proof causes Identity Manager to release the UID association using its existing lifecycle handling.

CLOSE returns success after those teardown requests complete. If a teardown operation fails, CLOSE returns failure, the session is no longer available, and the manager retains the necessary authority for a bounded retry worker. Failed OPEN replies and partial creation failures follow the same teardown path. A process-domain termination is asynchronous: success means termination was requested, not that every process has already exited. Init retains a revocable environment branch and the full dedicated sessions domain for each manager generation. On startup failure, dependency loss or manager exit it invalidates authentication, revokes the branch and terminates the sessions domain before another generation starts.

LIST_SESSIONS returns pages of `session_info` in unspecified order. Pagination is not a stable snapshot. Session and environment IDs are labels, not authority. There are at most 256 active, pending, or retained-cleanup sessions.

## Authentication frontend

The frontend is a capability provider trusted by the opener. It must accept the request in `session_frontend_request`, authenticate the caller as the provisioned Session Manager PID, and return a `session_frontend_response` directly to the manager. The request carries the target UID, requesting PID and whether the prompt is for OPEN or AUTHENTICATE. The response carries a length and up to 256 raw password bytes. A cancelled prompt is an error reply. Frontends should not disclose the password to the requesting application or any other service. The Identity Manager never receives the password or its hash.

For OPEN, `session_open()` delegates a `CAP_CALL` frontend proof directly to the manager and retracts it on failure. The manager holds that frontend for the life of the resulting session. For AUTHENTICATE, the trusted Identity Manager supplies the target UID and the original requester's PID. The Session Manager verifies that the capability caller is the provisioned Identity Manager, finds the supplied PID in the process subtree of an active session and asks that session's frontend. It does not create a session, change the requester's context or call back into the Identity Manager on this path. Requests for PIDs outside every session are denied. Membership searches are bounded to 4096 processes per session, so a larger or changing process list can cause a denial. The manager rechecks the session before completing authentication. As with other capability calls, an external revocation can race an already-admitted reply.

OPEN and AUTHENTICATE run on at most four workers, including the potentially blocking frontend and password calculation. Saturated requests return `UNAVAILABLE`. A separate single worker retries failed teardown. A frontend that never replies can occupy an authentication worker until it replies or the process exits, so frontends must implement their own cancellation and availability policy.

## Terminal login

Init supplies `login.elf` with the Session Manager PID, a manager capability restricted to OPEN, a TTY owner capability, an Identity Manager lookup capability and a TTY controller stream. The login process resolves the entered name to a UID and opens a session with its own frontend. A separate frontend thread handles both the initial password request and subsequent elevation requests, accepting calls only from the provisioned Session Manager PID.

For each prompt, login acquires an exclusive TTY lease, flushes queued input and configures noncanonical input. Usernames are echoed; passwords are not. The password prompt does not reveal the target UID. Unknown users and accounts without credentials receive the same prompt and a generic failure after entering a password. Terminal signals are disabled during entry, and temporary password buffers are cleared after use. Ending the lease restores the previous terminal attributes and discards input crossing the transition. The shell waits for the TTY to become available and redraws a partially entered command after a prompt.

The shell runs with the session's context and process domain; login remains outside that domain. When the shell exits, login closes the session and init starts a new login. If login dies, the Session Manager detects the lost frontend and terminates the session domain.

The shell accepts `sudo <program> [arguments...]` to launch a program in the root group context. It obtains that context through the Identity Manager and selects the requested program as the terminal foreground process. This is a shell launcher feature, not a standalone executable. Shell builtins are rejected because they execute inside the existing shell, rather than in a new elevated process. The test configuration grants `liestra` membership in the root group, which also gives it a path to the input group and other groups contained by root. Group membership permits applications to request those contexts directly; this configuration does not require a separate password for the group-only elevation.

## Credential catalogue

The credential file is separate from the Identity Manager's identity catalogue. It is a single YAML document with no includes. It must contain `format_version: 1` and a `credentials` sequence, with one `uid` and one `argon2id` PHC string per entry. For example, placeholders below must be replaced with a generated salt and hash:

```yaml
format_version: 1

credentials:
  - uid: 1000
    argon2id: '$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>'
```

Generate verifiers with an established Argon2id tool using a fresh random salt for each password. The manager uses the upstream Argon2 reference implementation, release 20190702, without its internal threading. It accepts version 19, 19,456-65,536 KiB of memory, 2-6 iterations, 1-4 lanes, and salts and tags of at least 16 bytes. These limits prevent a catalogue from requesting unbounded verification work. Up to 256 unique UIDs and a 1 MiB file are accepted. Duplicate or unknown fields, duplicate UIDs, malformed encodings, unsupported parameters and multiple YAML documents are rejected. The callback buffer is explicitly cleared after verification, and the reference implementation clears its working memory.
