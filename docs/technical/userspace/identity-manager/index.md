# Identity Manager

The Identity Manager implements persistent identity and group policy above the Context Manager. The kernel knows neither UIDs nor GIDs. UID/GID zero has no implicit privilege. Context IDs remain runtime identifiers and do not identify a persistent account.

Init launches the Host instance before the device manager, and the manager advertises its public service. The VFS, loader and session manager do not yet use identity policy. Its public protocol is in `userspace/include/protocol/identity_manager.h`, the direct-call client library is in `userspace/programs/identity_manager/include/runtime/identity_manager.h`.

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

Administrators should replace the configuration file atomically, rather than edit it in place during reload. The VFS service must remain usable without calling back into the Identity Manager when VFS permission enforcement is introduced. At present the VFS does not call it. If that changes, a non-reentrant acquisition path or a worker must be provided before connecting those components.

## Authorities and associations

Bootstrap receives three distinct root capabilities: PUBLIC for catalogue queries and policy-based acquisition, ADMIN for reload and unrestricted context listing, and BINDER for identity association. Possession of a UID or GID never confers BINDER authority. The bootstrap, supervisor, and eventual session manager decide who receives it. This first implementation has one trusted binder authority for the namespace, not per-account binder grants.

`SET_USER` and `SET_GROUP` require BINDER with `CAP_WRITE` and a directly delegated administrative proof on the context. A context may be associated with one UID and one GID, or neither. An account may be associated with multiple contexts, a GID may be associated with only one context. A competing GID association is logged and denied. An existing association cannot be silently replaced: explicitly clear it with INVALID before reassignment. Bind identities before sharing the context. A trusted binder is responsible for not changing the identity of contexts already shared with untrusted holders. When both UID and GID are present, their ordinary group memberships form a union, elevation into such a context gives access to its full assigned identity. Credential-based authentication is deferred.

At Identity Manager startup, init associates the initial context with `root`. Other groups do not automatically receive contexts, and a context need not be associated with a group.

The manager retains a context proof for each association and a small internal guard object derived from that proof to observe full revocation. A normal drop by the original owner is not revocation. A revoked proof or removed identity clears the association and revokes its dependent authorization paths. Deleting an account does not terminate processes or destroy contexts, those are the responsibility of the future session manager.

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

## Opaque authorization anchors

Both acquisition operations validate the exact delegated context proof, including its provider, caller and namespace. They select one concrete policy path. The path identifies the membership and the direct relation edges that authorized the request, not the grants subsequently derived. For a source with both UID and GID, it records which identity justified the path. No path is shared merely because two clients have the same context ID.

The manager publishes a unique internal object beneath the supplied proof, retaining an anchor with CAP_DERIVE | CAP_DELEGATE. AUTHORIZE delegates only CAP_DERIVE to the resource provider. It has no call, read, delegate or peer right and exposes no authorization protocol. A provider requests an appropriate UID/GID authorization itself, then uses the returned grant as a lifetime parent for its resource and drops the temporary grant.

ELEVATE uses the same anchor internally, requesting CONTEXT_OP_ISSUE from the Context Manager. Only the resulting ordinary context grant is returned to the client. The Context Manager requires CAP_MANAGE | CAP_DELEGATE on the target and a directly delegated foreign lifetime parent. The requested mask is limited by the target's default mask, the caller's grant and ordinary context rights. No administrative or peer right is returned by elevation.

```
exact source context grant
  -> internal authorization anchor
    -> elevated context OR provider's resource grant
      -> further delegations and derivations
```

If a policy path becomes invalid, the manager unpublishes the anchor object before acknowledging the reload or explicit association removal. All transitive descendants are revoked by the kernel. A surviving alternate policy path permits a new acquisition but does not repair the old one. Source-grant revocation is automatically propagated by the kernel. The separate target-association proof is a second dependency, its external revocation is observed through lifecycle events or subsequent dispatch, not atomically joined to the source by a multi-parent kernel edge. Calls already admitted by the kernel are not cancelled by ordinary grant revocation.

The manager collects unused anchors with `cap_revoke_if_unused()`. A grant with any descendant returns UNAVAILABLE and remains intact, including when the last temporary same-object handle has been dropped and foreign-resource children have been reparented to the anchor. Once a conditional revocation succeeds, the routing object is unpublished and the record freed. Collection is lazy on acquisition, lifecycle events and reload, not a timed sweep. There is no RELEASE_AUTHORIZATION operation. Failed acquisition delivery unpublishes the anchor immediately. The current kernel destroys a process's owned channels before dropping its local grants, a manager crash therefore revokes its own authorization objects and foreign descendants during structural teardown, instead of splicing them around a dropped anchor. The bounds on retained authorizations (2048) and associations (1024) are implementation limits, dead anchors are reclaimed before refusing an acquisition at the limit.

## Startup and provisioning

`identity_manager.elf` takes the trusted bootstrap PID, Context Manager PID, and initial configuration path as its three arguments. Application capabilities, in order, are the trusted Context Manager provider reference, exact read-only environment proof (CAP_CALL | CAP_READ), and the ready Signal. The ready payload is PUBLIC, ADMIN, BINDER, then the environment ID. The manager retains the provider capability.

Init starts the manager from a boot module after bootfs is mounted, before the device manager. The manager loads the path supplied by init before it advertises `system/identity-manager@1.0/default` using only PUBLIC rights and signals readiness. Init supplies `boot/boot_identities.yaml`, checks the Signal sender and environment, then binds the initial context to the `root` group. VFS discovers the configured identity manager through the registry and binds its own context to the `mount` group using a binder grant delegated temporarily by init. A failed initial load or binding causes manager startup to be retried. Init retains the three ready grants, supervises the process, and rebinds the initial context after a restart. After the root pivot and configured mounts are ready, init reloads `etc/identities.yaml`. This file includes `boot/boot_identities.yaml`, preserving the root and mount identities while adding any configured users and groups. Init repeats the reload after an identity manager restart or a configured mount change. A failed reload leaves the existing policy active and stops startup.

The startup wait is bounded to approximately ten seconds, and normal initialization failure sends an invalid ready payload. On exit, init clears the retained handles and restarts dependent services. Configuration paths resolve against the current VFS root, including after root rotation. The device manager uses identity policy when a driver catalog requests group contexts. Initial-user assignment, credential storage, password verification, session creation and per-account binder delegation are deferred.
