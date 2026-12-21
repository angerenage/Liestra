# Protocols and retained event histories

The input chain uses versioned registry services and synchronous capability calls. Producers retain bounded histories. Consumers keep sequence cursors and use coalesced Signals only as wakeup hints.

## Service identities and rights

| Service | Registry identity | Scope | Client rights |
| --- | --- | --- | --- |
| Logical input device | `devices/input@1.0/<provider-name>` | input context | call, read, write |
| Input manager | `input/manager@1.0/default` | input context | call, read, write |
| Keyboard controller | `input/keyboard@1.0/default` | input context | call, read |
| Text input | `input/text@1.0/default` | input context | call, read |
| TTY session | `io/tty@1.0/default` | global | call, read, write |

The rights in the table are available to clients that can discover each service's scope. The exact constants are in `userspace/include/protocol/input.h` and the protocol headers under each service's `include/protocol/` directory. The framebuffer terminal uses a private protocol and is not advertised in the registry. Init receives its capability directly and delegates the rights needed by the TTY. The TTY retains controller and owner rights for trusted grants from init.

Init creates an input context and associates it with the `input` identity group. The terminal, input manager, keyboard controller, and text input use that context for registry discovery. The device manager elevates through the Identity Manager and supplies the resulting context to drivers that request `input` in their catalog entries. Context-scoped input advertisements are visible to holders of that context.

Init creates the context because the framebuffer terminal starts before the installed input manager and needs the context for its input workers. The Identity Manager becomes available later in startup, when init binds the context to the group.

The boot policy permits the initial `root` context to elevate to `input`. Interactive shells run in separate UID-associated session contexts. The default `liestra` user has no path to the input group; root and other identities explicitly granted that access remain trusted with raw input.

## Logical input devices

`struct input_get_info_response` describes one immutable provider interface. It reports device class, descriptor counts, event capacity, maximum frame size, and output limits.

Control descriptors assign provider-local IDs to keys, buttons, relative axes, or absolute axes. Output descriptors identify synchronous controls such as keyboard lock indicators. Descriptor pages are immutable for the lifetime of one advertised service identity.

`INPUT_OP_READ_EVENTS` returns records strictly newer than `after_sequence`. Reading does not consume provider state. A consumer that falls behind receives `INPUT_READ_EVENT_FLAG_GAP` and resumes at the oldest retained record. `INPUT_EVENT_FLAG_FRAME_END` marks the last record in one coherent hardware frame.

HID and PS/2 currently retain 512 records and advertise a maximum of 128 records per frame in `userspace/programs/hid_driver/src/input.c` and `userspace/programs/ps2_driver/src/input.c`. These values verify the current providers but are not imposed by the protocol.

## Aggregate histories

The input manager, keyboard controller, and text-input service each assign new service-local sequence and frame numbers. They do not preserve upstream sequence values.

Each has a 4096-record ring and evicts complete oldest frames until a new frame fits. A read reports the current oldest and newest sequence plus a gap flag. No read advances a shared cursor, so clients are isolated as long as they retain their own cursor.

Input-manager and keyboard reads can end inside a frame when the requested count is small. Their internal consumers retain partial frames until a later read completes them. Text-input reads differ. `dispatch_read_events()` in `userspace/programs/text_input/src/server.c` requires the starting cursor to be on a frame boundary and returns only complete frames. A capacity too small for one complete frame is a bad argument.

Sequence and frame exhaustion is treated as a fatal internal failure. Counters are nonzero and are not reset during a service process lifetime.

## Input checkpoints

The manager, keyboard controller, and text service each provide a checkpoint operation. The manager samples and processes the retained prefix of each active provider, the keyboard controller processes the resulting manager prefix and the text service processes the resulting keyboard prefix. Each reports its own sequence at a complete-frame boundary. The text checkpoint also reports the highest composition ID allocated so a consumer can reject later frames that finish an older composition.

A checkpoint does not remove records or move another consumer's cursor. A busy service, an unstable topology, or a failed upstream connection can make the operation unavailable. Consumers must then reconnect and obtain a fresh checkpoint before relying on its cutoff.

## Topology snapshots

Input-manager sources and keyboards use monotonically increasing topology generations. A client first reads metadata, then supplies that exact generation to enumeration and descriptor calls. A concurrent add or removal changes the generation and makes the old request unavailable.

Source and keyboard IDs are nonzero and are not reused within the service process. A restart creates a new service owner and resets the counters, so IDs are not stable across provider processes.

## Notification Signals

Each event producer owns one Signal and delegates `CAP_WAIT` to clients. Publication sends the newest sequence in payload argument zero with coalescing enabled. The payload is advisory. Consumers read until the service returns unavailable, then wait again.

This ordering prevents a lost wakeup when a Signal is already pending. It does not reserve one notification per frame. Signal queue counts therefore cannot be used as event counts.

## Generic byte Streams

`userspace/include/runtime/stream.h` defines synchronous read and write calls. `stream_read()` and `stream_write()` in `userspace/runtime/stream.c` bound one transfer to the capability message limits and validate response sizes.

Unlike retained input histories, a Stream has shared read and write cursors for all grants to the same object. Reads may block by leaving the capability call pending. A successful empty response to a nonempty read means end of stream, not temporary unavailability.

The terminal and TTY session implement readable and writable Stream operations. Terminal Stream access requires privileged rights. Ordinary clients use the TTY, which applies terminal attributes and exclusive ownership. Standard I/O wrappers in `userspace/system/display.c` repeatedly issue writes until the complete caller buffer is accepted.

Continue with [input manager aggregation](input-manager.md) or [terminal input conversion](terminal-input.md).
