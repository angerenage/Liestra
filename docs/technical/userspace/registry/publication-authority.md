# Publication authority

Discovery and global publication use distinct registry routing objects. Possessing the registry service capability does not authorize direct global publication. Init receives the independent Global publication grant alongside its discovery grant in the registry's ready Signal. It can distribute this authority through normal capability delegation. No registry operation issues publication authority.

Global publication rights are `CAP_CALL | CAP_WRITE | CAP_DERIVE`, full rights add `CAP_DELEGATE | CAP_REVOKE`. Advertisement guards use routing IDs from the same monotonic allocator as owner-liveness objects.

## Direct global advertisements

Direct advertisements are allowed only on the Global publication object and require the publication rights. The discovery object rejects direct advertisements. The retained service grant must be an exact live direct delegation from the authenticated caller. The advertisement has two independent liveness objects: the owner-liveness object already published to the owner, and an authority guard derived from the exact publication grant and owned by the registry. Full revocation of that grant invalidates the guard and removes the advertisement, even if its owner and service grant remain live. A lookup also checks the guard before granting a service, without waiting for a channel event. Existing direct client grants remain independent of publication authority and are not revoked by withdrawal or guard retirement.

The ordinary `registry_advertise()` and `registry_advertise_with_rights()` helpers select the installed publication grant, not the discovery grant. Explicit-authority helpers also accept an explicit grant. The loader does not implicitly copy publication authority. An optional standard startup slot carries a publication grant only when the launcher explicitly delegates one. Init supplies the Global grant to its trusted boot and installed service launch paths, not its interactive shell path; the Device Manager receives delegable authority and passes a restricted grant to its configured drivers. This preserves current global direct providers during migration. No name list or caller-PID exception gives ordinary programs global publication rights. When the registry restarts init clears both runtime grants and installs the new bootstrap grants.

## Scope-specific advertisements

Local publication will use existing Context Manager grants directly, rather than introduce intermediate publication objects:

| Scope | Authority source |
| --- | --- |
| Global | The independent root publication grant returned directly to init during registry bootstrap. |
| Environment | An authenticated environment grant with `CAP_CALL | CAP_READ | CAP_MANAGE | CAP_DERIVE | CAP_DELEGATE`. |
| Context | An authenticated context grant with `CAP_CALL | CAP_READ | CAP_DERIVE | CAP_DELEGATE`. |

When local factory registration is implemented, the registry will validate an exact grant delegated by the authenticated caller, including its rights, provider and object type. Scope IDs will come from the trusted Context Manager. The advertisement's authority guard will be derived directly from that proof; no additional publication authority will be issued. The temporary proof must be dropped, not revoked, after successful derivation, preserving the guard's dependence on the original grant. On failure it must be retracted. Dropping the original grant preserves descendants, whereas full revocation removes the dependent guard.

Local factory registration, scope filtering (including enumeration, browsing and watches), factory invocation and authorized shadowing are not implemented yet. Until then only direct global advertisements are accepted. There is no local direct-publication fallback.
