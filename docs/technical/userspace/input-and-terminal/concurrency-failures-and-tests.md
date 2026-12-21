# Input and terminal concurrency, failures, and tests

The services combine serialized main loops, detached capability servers, blocking waiter threads, and short spin locks. Kernel capability and Signal teardown provides the final cleanup when a service process exits.

Init starts the terminal, input manager, keyboard controller, and text input in the input context. The input manager and keyboard controller accept no positional arguments or startup capabilities. Text input accepts at most one absolute layout path. The terminal receives a framebuffer capability and no positional arguments.

## Locking and state ownership

The input manager's main thread and checkpoint worker serialize discovery, source processing, and upstream cursors with `processing_locked`. Its server thread reads topology and history under `input_manager.lock`. Registry and source waiters only modify atomic dirty, dead, and revision fields before sending a private wakeup. A source read and an output call to the same provider cannot be in flight through the manager at the same time.

The keyboard controller follows the same model, with a repeat thread that updates timers and appends events under `keyboard_controller.lock`. A retry thread delays manager attachment and LED retries without blocking the main loop. Its main thread and checkpoint worker serialize the manager connection and cursor; the main thread handles reconciliation and LED routing.

Text translation, controller reconnection, and checkpoints serialize on `translation_locked`. The retained text ring and sequence counters use `text_input.lock`. Checkpoint requests run in separate workers, a busy checkpoint or upstream processing path returns unavailable instead of blocking the capability server on a reentrant request.

The terminal server, text worker, and pointer worker share rendered state under `terminal.lock`. The terminal-input byte ring has a separate lock. Preedit changes take the input lock before the terminal lock. The TTY releases `session.lock` before terminal calls, Signal waits, process kills, and capability drops. A separate transition lock serializes foreground and exclusive changes with terminal writes, attribute changes, and interrupt delivery. Input epochs and attribute generations prevent an interrupt from an earlier state from crossing a transition.

The TTY handles ownership, attribute, and flush transitions in a worker so its request loop can answer callbacks during an upstream checkpoint. Reads, writes, and other transitions that would wait on the paused input transition return unavailable, ordinary queries remain available. The terminal likewise handles discard in a worker, leaving its request loop available. All locks are busy-wait spin locks implemented with atomic test-and-set. They provide mutual exclusion but no fairness.

## Blocking calls under locks

Terminal rendering holds the terminal lock across FreeType cache access and direct framebuffer writes. Large Stream writes therefore delay cursor, clipboard, selection, and input-overlay operations.

TTY replies to some pending reads while holding the session lock. Capability reply delivery is nonblocking at the provider API boundary, but a reply failure still removes that pending entry. Input bytes are consumed only after a successful reply.

Terminal and TTY blocking reads retain only kernel call IDs. If a caller disappears, the kernel cancels its call. Both servers drain channel lifecycle events without associating them with queued reads, so a dead entry can occupy pending capacity until input arrives or a discard occurs. A later failed reply removes that entry without consuming bytes, allowing the next queued reader to receive them.

## Failure and restart boundaries

- Input-manager registry failure, aggregation invariant failure, notification failure, or source-cleanup failure terminates the process.
- A malformed input provider is isolated through quarantine. Internal allocation or thread-creation failure terminates the manager.
- Keyboard-manager loss removes all keyboards and reconnects. Internal state, repeat-thread, or notification failure terminates the controller.
- Text input reconnects after keyboard-controller loss. Layout, translation, publication, or cleanup failure terminates the service.
- TTY worker failures kill the TTY process. Individual foreground-kill failures are logged and tolerated.

Init restarts each service process independently. The input manager and keyboard controller reconnect through registry watches. Text input and terminal workers poll.

## Resource limits

Important fixed limits include:

| Resource | Limit |
| --- | --- |
| Manager, keyboard, and text retained rings | 4096 records each |
| Maximum normalized frame | 128 records |
| Input-manager sources | 1024 |
| Keyboards | 1024 |
| Terminal input bytes | 64 KiB |
| Terminal and TTY pending reads | 64 each |
| TTY input bytes | 4096 |
| Terminal scrollback | 4096 lines |
| Terminal glyph cache | 512 entries |
| Text layout file | 1 MiB |

Event rings evict complete frames and report gaps. The TTY retains at most 4096 input bytes and discards new ordinary bytes that do not fit. Editing and interrupt characters are still processed when the queue is full.

## Restart limits

- No service persists state across a process restart. Sequence numbers, topology generations, source IDs, keyboard IDs, compositions, scrollback, clipboard, and foreground state are process-local.

## Test coverage

The `input_manager_checkpoint`, `keyboard_checkpoint`, `text_input_checkpoint`, and `terminal_input` hosted tests exercise retained upstream prefixes, independent histories, concurrent publishers, old compositions, blocked writers, and reconnection races. `terminal_server` and `tty_server` check that callbacks can complete while a discard is waiting. The `tty_client`, `tty_discipline`, and `tty_server` hosted tests also cover request validation, canonical editing and EOF, configurable controls, noncanonical timing, exclusive access, process and lease loss, interrupt isolation, and failed replies. `terminal_stream_access` checks rights at the terminal boundary. `terminal_bootstrap` and `init_terminal` cover the private ready handshake, failed publication, and revocation during cleanup. `init_identity`, `identity_manager`, and `device_manager_group_contexts` cover input group binding, boot policy, and group elevation. `init_output_stream` covers output routing and in-flight destination replacement. The `login_auth`, `login_tty`, and `login_frontend` tests cover unknown-user prompts, password echo suppression, lease cleanup, cancellation, and trusted manager validation; `shell_tty` covers waiting for a lease to end.

Capability, Signal, channel, process, registry, and userspace-loader tests cover underlying mechanisms. The complete input and terminal service chain also needs end-to-end coverage for history gaps, malformed providers, reconnects, foreground races, renderer rollback, and worker failure.

Return to the [userspace input and terminal index](index.md).
