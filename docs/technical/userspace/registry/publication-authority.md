# Publication authority

Discovery and global publication use distinct registry routing objects. Init receives the independent Global publication grant alongside discovery in the ready Signal and distributes it explicitly. The full bootstrap grant also carries `CAP_ALLOCATE`, only the Context Manager receives the restricted shadow allocator grant. Publication-only grants do not carry that right. No registry operation issues publication authority, the loader never implicitly inherits it.

| Scope | Source authority |
| --- | --- |
| Global | Registry publication grant with `CAP_CALL | CAP_WRITE | CAP_DERIVE`. |
| Environment | Environment grant with `CAP_CALL | CAP_READ | CAP_MANAGE | CAP_DERIVE | CAP_DELEGATE`. |
| Context | Context grant with `CAP_CALL | CAP_READ | CAP_DERIVE | CAP_DELEGATE`. |

Global registration calls the publication object. Local registration calls discovery with an exact delegated proof (the source's required rights without `CAP_DELEGATE`). The registry validates the direct delegator, the trusted Context Manager endpoint and the environment or context operation, and obtains scope IDs from the resulting metadata. No intermediate publication authority or caller-supplied scope ID is accepted.

The advertisement guard is derived from the exact global grant or local proof. The latter is dropped before acknowledging the request, preserving its descendants. Full revocation of the source removes the guard, dropping it preserves descendants. Owner liveness is independent. Lookup checks factory and guard liveness before selecting a record. Withdrawal requires the same scope authority and authenticated owner.

Init and Device Manager retain the existing explicit distribution of Global grants to trusted system providers. The fixed-service helpers use a provider-local factory; no direct advertisement exists in the catalogue. Ordinary custom factories can use `registry_advertise_factory()` to publish in the current context, or `registry_advertise_factory_in_scope()` for an explicitly selected authority.
