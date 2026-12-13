# Shadowing

The Context Manager receives a restricted Registry allocation capability at bootstrap (`CAP_CALL | CAP_ALLOCATE`). Creating an environment or a context returns two independent capabilities: its normal authority and its root shadow authority. The Host environment receives its shadow authority at bootstrap as well. The allocation request is reserved to the trusted allocator, its scope IDs are not a public authority proof.

## Policy

Each environment and context has one mutable policy. Initially it is an empty whitelist, so ordinary local advertisements cannot mask a broader service. A whitelist permits matching identities, a blacklist permits nonmatching identities. The list is retained when changing the mode.

Rules select a namespace (including descendants), a protocol or a named service. An empty namespace selects the entire catalogue. Major and minor versions never participate in these rules. Resolution first chooses a scope for the service identity and then checks protocol version compatibility. If the selected scope does not offer a compatible revision, or its factory refuses acquisition, discovery does not fall back to a masked scope.

The environment policy bounds the ability to mask a Global identity in that environment. A Context advertisement masking such an identity must also be permitted by its context policy. An environment-local identity with no Global advertisement can be masked independently by its context policy. Ordinary advertisements with no broader conflict need no shadow authorization.

Publication does not carry a shadow authority. The Registry consults the policy on discovery, including enumeration, browsing and watches. Policy changes can reveal or suppress existing advertisements without changing their factory grants. Previously acquired capabilities are not revoked by a policy change.

## Authority operations

All calls require `CAP_CALL` in addition to the following rights:

| Operation | Additional rights | Effect |
| --- | --- | --- |
| `INFO`, `LIST_RULES` | `CAP_READ` | Read policy information and rules intersecting the authority's selectors. |
| `ADD_RULE`, `REMOVE_RULE` | `CAP_WRITE` | Modify a rule contained in the authority's selectors. |
| `CLEAR_RULES` | `CAP_WRITE` | Clear the list; requires an unrestricted authority. |
| `SET_MODE` | `CAP_MANAGE` | Set whitelist or blacklist; requires an unrestricted authority. |
| `DERIVE` | `CAP_DERIVE` | Create an attenuated configuration authority. |
| `CREATE_BYPASS` | `CAP_MANAGE`, `CAP_DERIVE` | Create a restricted discovery capability. |

Derivation supplies a union of selectors and a rights mask, neither of which may exceed the calling authority. All configuration authorities refer to the same policy, they do not create independent rule lists. Revoking a derived configuration authority removes its future power to edit the policy, not previously committed edits. The policy belongs to its scope's lifetime anchor, not to an individual administrator's handle. Destruction or revocation of that anchor removes the policy and its authority objects.

## Bypass

`registry_shadow_create_bypass()` produces a Registry discovery capability restricted to the requested union of selectors. A context bypass skips the context's advertisements, an environment bypass skips the environment and its contexts. The original context proof remains required and must belong to the bypass's scope. The factory still receives that context, not a synthetic context. A bypass is derived from the calling authority and cannot be used to modify policy or publish services.

Use the existing Registry discovery operations through the new explicit `registry_*_from()` helpers. The manager may use the bypass itself or delegate it to a proxy. The helpers use the ordinary installed Registry when passed `CAP_ID_INVALID` as their Registry argument. Bypass acquisition and watch operations require `CAP_DELEGATE` so the Registry can retain a same-object child of the exact calling grant with `CAP_CALL`. Enumeration and browsing only require `CAP_CALL`. Dropping a parent handle preserves live descendants, full revocation or removal of `CAP_CALL` invalidates the retained authority. The worker checks this authority before invoking the factory and again around result delegation. A watch checks it before notifications. Services already acquired remain independent of subsequent bypass revocation.

Configure the policy before launching providers if applications must never acquire the unshadowed service. The Registry does not retroactively revoke capabilities already acquired. The existing fixed-service publication helpers retain their explicit Global publication behavior, providers still need to publish at the intended local scope. Shadowing itself requires no provider-specific operation.
