# Contextual discovery

The registry still stores one global catalogue in this revision. Discovery is an operation performed with a context grant, not an implicit property of the calling process. [Global publication](publication-authority.md) requires its own authority. Environment and Context publication will use existing environment and context grants directly when scoped factory advertisements and their visibility projections are implemented.

## Bootstrap and provider identity

The registry starts before the Context Manager. `GET_INFO`, `ADVERTISE`, `WITHDRAW` and `UNWATCH` do not require a context. After the Context Manager signals readiness, init installs a directly delegated `CAP_CALL` reference to its manager object using `REGISTRY_OP_SET_CONTEXT_PROVIDER`. The registry only accepts this operation from its authenticated init PID. A replacement drops the previous reference. No service advertisement is used as a trust anchor.

Discovery fails closed until the provider is configured. The Context Manager must not issue registry calls from its context info handler or its shutdown path: the registry performs the context info call synchronously. Endpoint destruction and the existing advertisement liveness mechanism remove its advertisement.

## Context grants

`ACQUIRE`, `GRANT`, `ENUMERATE`, `BROWSE` and `WATCH` carry the ID of a context grant directly delegated to the registry. The library obtains the current runtime context by default; the `_in_context` variants accept an explicit context. No implicit context switching takes place. Transfer requires a live, caller-owned source grant with `CAP_CALL | CAP_READ | CAP_DELEGATE`.

The server validates the exact delegated grant against its own process, `REGISTRY_CONTEXT_PROOF_RIGHTS` (`CAP_CALL | CAP_READ`), the authenticated caller as direct delegator, and the trusted Context Manager provider. It then uses `context_get_info()` to invoke `CONTEXT_OP_INFO` and validate the response size. The returned context and environment IDs must be valid. The manager, environment and context operation enums are separate, with distinct wire values because their objects share an endpoint. Manager and environment objects reject the context info operation. Reading context metadata still requires `CAP_READ`. A raw object ID, another process's grant or a grant from an unrelated endpoint cannot authorize discovery.

The client attempts to retract its temporary proof after a non-watch request, independently of whether it succeeds. Direct global service grants retain their existing lifetime and are not descendants of the proof. `GRANT` remains restricted to init and uses the presented context for discovery, not the target's current context.

A successful watch transfers its delegated context grant and Signal grant to the registry. The registry checks that its context grant still carries exactly `CAP_CALL | CAP_READ` before notification; it removes the watch and drops both grants if validation fails. Dropping an original context grant preserves descendants, whereas revoking its subtree invalidates dependent watches. The existing owner-liveness object removes the watch when its owner exits. Unwatch is owner-authorized and does not require the context to remain valid. Init reinstalls its watches after the Context Manager restarts.

## Remaining work

Scoped factory advertisements, scope filtering, factory calls and authorized shadowing are separate changes. The existing direct advertisements remain global and require the Global publication authority.
