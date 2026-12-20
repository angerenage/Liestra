# Identity Manager

The Identity Manager implements persistent identity and group policy above the Context Manager. The kernel knows neither UIDs nor GIDs. UID/GID zero has no implicit privilege. Context IDs remain runtime identifiers and do not identify a persistent account.

Init launches the Host instance before the device manager, and the manager advertises its public service. Its public protocol is in `userspace/include/protocol/identity_manager.h`. The direct-call client library is in `userspace/programs/identity_manager/include/runtime/identity_manager.h`.

## Persistent policy

Each manager is provisioned for one environment. Numeric IDs are local to that manager's catalogue. For example, `/etc/identities.yaml` can contain:

```yaml
format_version: 1

includes: 
  - identities/local.yaml

users:
  - uid: 1000
    name: alice
    primary_gid: 100
    home: /home/alice
    groups: [200]

groups:
  - gid: 100
    name: users

  - gid: 200
    name: administrators
    member_of: [100]
    contains: [300]

  - gid: 300
    name: infrastructure
    contains: [301, 302]

  - gid: 301
    name: mount

  - gid: 302
    name: network

retired_uids: []
retired_gids: []
```

A primary group is a direct membership, `groups` are the supplementary direct memberships. A `member_of` edge grants ordinary membership transitively. A `contains` edge permits elevation, but does not confer ordinary membership. Elevation may traverse both edge types, including groups with no associated context. Virtual groups need no separate representation. Cycles, including mixed-edge cycles, missing references, duplicate identities or edges, unknown fields and multiple YAML documents are rejected.

Names are labels, IDs survive renames. Removing an identity does not retire its ID, to permanently prevent reuse, add it to `retired_uids` or `retired_gids`. Reload rejects removal or reuse of explicitly retired IDs. Maintaining these tombstones across reboots is the administrator's responsibility. The server cannot detect rollback of the entire disk state. The bounds are 256 users, 256 groups, 2048 supplemental memberships, 2048 relations, 4096 retired IDs of each kind, 1 MiB per file and 64 distinct files per configuration.

`RELOAD` takes a path relative to the VFS root. Each file can contain an optional `includes` sequence of paths, also relative to that root. Paths must be normalized, with no empty, `.` or `..` components, and at most 255 bytes. Included files use the same format as the main file, including the version and the four identity and retirement sequences. Dependencies are traversed recursively; shared files are read once and cycles are rejected. References may cross file boundaries, and all records together must form a valid policy.

The manager reads and validates the entire graph before installing it. A missing or invalid file leaves the active policy and grants unchanged. Identities with the same numeric IDs retain their context associations. Grants remain valid when their authorization paths still exist, removing an identity or changing relationships can revoke affected grants. Files are read individually, so administrators must coordinate updates if a consistent set of multiple files is needed.

Replacing a configuration file atomically allows the manager to read a complete version of that file. Reload runs on the dispatcher, so VFS reads of the catalogue must be able to complete while the Identity Manager is waiting for them.

## Authorities and associations

Init receives three root capabilities. PUBLIC supports catalogue queries and policy-based acquisition. ADMIN supports reload, unrestricted context listing and authenticator configuration. BINDER controls identity associations throughout the namespace.

`SET_USER` and `SET_GROUP` require BINDER with `CAP_WRITE` and a directly delegated administrative proof on the context. A context can have one UID and one GID, each optional. An account can be associated with multiple contexts. A GID identifies at most one context per manager. To reassign an identity, the binder clears the existing association with INVALID before setting a new one. Processes holding the context observe its assigned identities, including subsequent changes. When both UID and GID are present, their ordinary group memberships form a union.

At Identity Manager startup, init associates the initial context with `root` and the input context with `input`. Other groups do not automatically receive contexts, and a context need not be associated with a group.

The manager retains a context proof for each association and derives a guard object from that proof to observe full revocation. Dropping the original grant preserves the delegated proof. Revoking the proof or removing the identity clears the association and revokes its dependent authorization paths. Context collection follows the Context Manager's grant and call lifetime rules.

## Protocol

All calls require CAP_CALL. Catalogue queries additionally require CAP_READ. The five listing operations support optional server-side filters and pagination of matching records. LIST_MEMBERSHIPS lists supplementary direct memberships, primary memberships appear in user records. LIST_RELATIONS exposes direct edges, not the transitive closure. The client library implements lookup by ID and name as filtered listings. LIST_CONTEXTS requires a directly delegated source proof and shows that context and group-associated contexts reachable by elevation, ADMIN with CAP_WRITE may list all registered associations.

| Operation | Purpose |
| --- | --- |
| GET_INFO | Namespace metadata and current policy revision |
| LIST_USERS | UID, name, effective ordinary group filters |
| LIST_GROUPS | GID, name filters |
| LIST_MEMBERSHIPS | UID, GID filters |
| LIST_RELATIONS | Source GID, destination GID, relation kind filters |
| GET_CONTEXT | Authenticated context's UID/GID |
| LIST_CONTEXTS | Visible associations, UID/GID/context ID filters |
| SET_USER | Bind or clear a UID, BINDER + CAP_WRITE |
| SET_GROUP | Bind or clear a GID, BINDER + CAP_WRITE |
| AUTHORIZE | Obtain opaque derivation grant for a UID or ordinary group |
| ELEVATE | Obtain context associated with a GID |
| RELOAD | Load a catalogue and its dependencies from a path, ADMIN + CAP_WRITE |
| SET_AUTHENTICATOR | Install, replace or clear a directly delegated Session Manager grant, ADMIN + CAP_WRITE |

## Opaque authorization anchors

Both acquisition operations validate the exact delegated context proof, including its provider, caller and namespace. They select one concrete policy path. The path identifies the membership and the direct relation edges that authorized the request, not the grants subsequently derived. For a source with both UID and GID, it records which identity justified the path. No path is shared merely because two clients have the same context ID.

The manager publishes a unique internal object beneath the supplied proof, retaining an anchor with CAP_DERIVE | CAP_DELEGATE. AUTHORIZE delegates only CAP_DERIVE to the resource provider. It has no call, read, delegate or peer right and exposes no authorization protocol. A provider requests an appropriate UID/GID authorization itself, then uses the returned grant as a lifetime parent for its resource and drops the temporary grant.

`ELEVATE` requires a group path from the source to the target GID. If the target has an assigned UID different from the source UID, including when the source has no UID, the manager asks the configured Session Manager to authenticate the target UID for the original requester PID. If the target has no UID or both UIDs match, the group path suffices. Missing, revoked or unsuccessful authentication denies elevation. Authentication runs on at most eight detached workers so that the dispatcher can continue serving requests. After the frontend returns, the worker revalidates the group policy, source and target bindings, directly delegated source proof and current authenticator before issuing the grant. It checks the proofs again before delivery. An invalidated policy path, changed binding, authenticator replacement or revocation invalidates the pending request.

`SET_AUTHENTICATOR` accepts either an invalid capability to clear the setting or a directly delegated grant with exactly `CAP_CALL | CAP_MANAGE`. Init retains the parent grant and can revoke it to invalidate authentication even if a reply is lost. The Session Manager accepts the original requester PID only from its provisioned Identity Manager. Credentials pass directly between the trusted frontend and the Session Manager and never enter the Identity Manager or requesting application.

The manager passes the anchor to `CONTEXT_OP_ISSUE` and returns the resulting context grant to the caller. The Context Manager requires `CAP_MANAGE | CAP_DELEGATE` on the target and a directly delegated lifetime parent. The requested rights must fit the target's default mask, the calling grant and `CONTEXT_DEFAULT_RIGHTS`.

```
exact source context grant
  -> internal authorization anchor
    -> elevated context OR provider's resource grant
      -> further delegations and derivations
```

If a policy path becomes invalid, the manager unpublishes the anchor object before acknowledging the reload or explicit association removal. All transitive descendants are revoked by the kernel. A surviving alternate policy path permits a new acquisition but does not repair the old one. Source-grant revocation is automatically propagated by the kernel. The separate target-association proof is a second dependency, its external revocation is observed through lifecycle events or subsequent dispatch, not atomically joined to the source by a multi-parent kernel edge. Calls already admitted by the kernel are not cancelled by ordinary grant revocation.

Setting or clearing a target's UID revokes elevation anchors into that context. Setting the same UID preserves the binding. An elevation into a context with an assigned UID also depends on the source's UID binding, even when its GID supplies the group path.

The manager collects unused anchors with `cap_revoke_if_unused()`. A grant with any descendant returns UNAVAILABLE and remains intact, including when the last temporary same-object handle has been dropped and foreign-resource children have been reparented to the anchor. Once a conditional revocation succeeds, the routing object is unpublished and the record freed. Collection is lazy on acquisition, lifecycle events and reload, not a timed sweep. There is no RELEASE_AUTHORIZATION operation. Failed acquisition delivery unpublishes the anchor immediately. The current kernel destroys a process's owned channels before dropping its local grants, a manager crash therefore revokes its own authorization objects and foreign descendants during structural teardown, instead of splicing them around a dropped anchor. The bounds on retained authorizations (2048) and associations (1024) are implementation limits, dead anchors are reclaimed before refusing an acquisition at the limit.

## Startup and provisioning

`identity_manager.elf` takes the trusted bootstrap PID, Context Manager PID, and initial configuration path as its three arguments. Application capabilities, in order, are the trusted Context Manager provider reference, exact read-only environment proof (CAP_CALL | CAP_READ), and the ready Signal. The ready payload is PUBLIC, ADMIN, BINDER, then the environment ID. The manager retains the provider capability.

Init starts the manager from a boot module after bootfs is mounted, before the device manager. The manager loads the path supplied by init before it advertises `system/identity-manager@1.0/default` using only PUBLIC rights and signals readiness. Init supplies `boot/boot_identities.yaml`, checks the Signal sender and environment, then binds the initial context to `root` and the input context to `input`. VFS discovers the configured identity manager through the registry and binds its own context to the `mount` group using a binder grant delegated temporarily by init. A failed initial load or binding causes manager startup to be retried. Init retains the three ready grants, supervises the process, and rebinds both contexts after a restart. After the root pivot and configured mounts are ready, init reloads `etc/identities.yaml`. This file includes `boot/boot_identities.yaml`, preserving the root, mount, and input identities while adding any configured users and groups. Init repeats the reload after an identity manager restart or a configured mount change. A failed reload leaves the existing policy active and stops startup.

The startup wait is bounded to approximately ten seconds, and normal initialization failure sends an invalid ready payload. After the persistent root and complete catalogue are ready, init starts the Session Manager and installs its authenticator. On Identity Manager exit, init invalidates the session generation before restarting dependent services. Configuration paths resolve against the current VFS root, including after root rotation. The device manager uses identity policy when a driver catalog requests group contexts.
