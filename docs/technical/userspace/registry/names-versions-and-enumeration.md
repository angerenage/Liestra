# Registry names, versions, and enumeration

`struct registry_service_selector` carries the namespace path, protocol name, major and minor versions, and service name. The identity consists of the namespace, protocol, major version, and service name. The minor version is mutable advertisement data rather than part of the identity, as are the capability, owner, and rights. Withdrawal ignores the selector's minor version.

## Name validation

Validation is implemented by `registry_state_name_valid()`, `registry_state_namespace_valid()`, `registry_state_query_valid()`, and `registry_state_selector_valid()` in `userspace/programs/registry/src/registry.c`.

- Protocol names, service names, and namespace components are 1 to 63 bytes.
- Valid characters are ASCII letters, digits, underscore, hyphen, and period.
- `.` and `..` are rejected as complete names or namespace components.
- Namespace paths contain slash-separated components with no leading, trailing, or repeated slash.
- A namespace path is at most 255 bytes.
- Selectors and protocol queries require a nonempty namespace. Only browsing accepts the empty root namespace.

The fixed-size request fields must contain a terminating null byte within their declared capacity. Major and minor values use the full `uint32_t` range. The registry assigns no special meaning to a beta protocol marker or to major version zero.

## Compatibility

`query_matches()` requires an exact namespace, protocol name, and major version. The advertised minor version must be greater than or equal to the requested minor version.

There is one live advertisement for each identity in a scope, so a named query selects at most one visible record. Changing the minor version replaces the existing advertisement. The registry does not negotiate a minor version, choose among several compatible revisions of the same identity, or inspect protocol payload compatibility. The protocol's evolution rules remain a contract between providers and clients.

For example, a query for namespace `devices` and protocol `input` at major 1 minor 0 matches a named major 1 advertisement at minor 0 or later. It does not match major 2 or another namespace. The actual constants for input, filesystems, loaders, terminals, and other services live in their protocol headers under `userspace/include/protocol/` or the providing program's `include/protocol/` directory.

## Advertisement ordering and enumeration

Advertisements form a singly linked list sorted by namespace, protocol, major version, then service name. `registry_state_enumerate()` makes two passes over that list. The first computes the compatible total. The second returns the requested offset and size page as `registry_service_info` records.

Each result contains the selector, including the advertised minor version, and the client-rights mask. It does not contain the owner PID or a service capability. `registry_acquire()` is required for those.

Enumeration is not a snapshot. An advertisement can change between page calls. `enumerate_sources()` in `userspace/programs/input_manager/src/input_manager.c` handles this by comparing the total on every page and retrying an unstable traversal up to three times.

## Namespace browsing

`registry_state_browse()` derives immediate children from all live advertisements:

- At the empty root it returns the first component of every namespace.
- Below a namespace it returns immediate child namespaces.
- At an exact advertised namespace it returns protocol name, major, and minor entries.

`browse_add()` deduplicates exact entries and sorts namespaces before protocols, then by name, major, and minor. The implementation builds the complete unique result vector with geometric `realloc()` growth before applying offset and size. Different advertised minor versions therefore remain separate protocol entries.

Runtime enumeration and browsing cap a response at `CAP_MAX_RESPONSE_SIZE`. Their zero-size form obtains only the total. The registry has no stable cursor or generation tied to a page sequence.

## Manual inspection

The `regquery` command inspects the registry visible in its current context:

```sh
regquery browse                   # immediate root namespaces
regquery browse devices           # children and protocols under devices
regquery list devices/input@1.0    # compatible input 1.0 services
regquery list devices/input@1.2    # compatible input 1.2 services
```

Browse prints full namespace paths with a trailing slash and protocols as `namespace/protocol@major.minor`. Listing prints full `namespace/protocol@major.minor/service` selectors and comma-separated client-rights names. Unknown rights bits are shown as a hexadecimal mask. Empty results produce no output. Both commands page through results, if the reported total changes between pages, they report an error and should be retried. A constant total does not guarantee a consistent snapshot if entries change during the query.
