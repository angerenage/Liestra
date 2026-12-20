# TTY session and foreground ownership

`userspace/programs/tty_session/` provides the single system TTY as a bidirectional Stream with native terminal attributes. The service owns the line discipline and mediates access to the framebuffer terminal. Its protocol is independent of a platform's `struct termios`, allowing a later compatibility layer to map supported POSIX operations onto it.

## Capabilities and startup

Init launches the TTY with a privileged terminal capability and waits for `io/tty@1.0/default`. The registry gives ordinary clients call, read, and write rights. Init can grant a foreground controller additional manage and delegate rights, and can grant a trusted owner execute rights for acquiring exclusive access. All calls require call rights.

Read, write, and attribute operations use the TTY capability. A controller selects the foreground process and manages terminal selection and clipboard contents. Terminal dimensions, cursor, selection, and clipboard queries are forwarded through the TTY. The framebuffer terminal is not advertised in the registry; init passes its private capability to the TTY. Upstream input services are published in the input context, which init provides to the trusted input pipeline.

Login opens each interactive session with its own UID-associated context. The default `liestra` user has no path to the input group and cannot elevate to raw input. The root identity and any other identity explicitly granted access to that group remain trusted with raw input even during an exclusive TTY lease.

With no selected foreground process, reads require a controller grant. When a foreground PID is selected, reads must come from that PID. Writes and attribute changes are available to ordinary clients unless an exclusive lease is active.

## Attributes and input

`struct tty_attributes` contains input, output, and local flags, five configurable control characters, and the minimum and timeout values for noncanonical reads. `TTY_CONTROL_DISABLED` disables a control character. Unrecognized flag bits and nonzero reserved fields are rejected.

The default enables canonical input, echo, erase echo, interrupt processing, carriage-return to newline conversion, and newline to carriage-return/newline output conversion. Canonical reads complete at newline, the configured end-of-line character, or EOF. Erase removes one UTF-8 character from the unfinished line and kill removes the unfinished line. EOF after input completes that input. EOF at the start of a line completes a read with zero bytes.

When canonical mode is disabled, `minimum` and `timeout_deciseconds` control a read, with the minimum limited by the requested size:

| Minimum | Timeout | Completion |
| --- | --- | --- |
| zero | zero | Immediately, with any available bytes. |
| zero | nonzero | On the first byte or expiry of a timer started by the read. |
| nonzero | zero | When the minimum number of bytes is available. |
| nonzero | nonzero | At the minimum, or after an inter-byte timer expires following the first byte. Each new byte restarts that timer. |

The timer is serviced at 100 ms intervals. Echo and newline echo are separately controlled. Disabling echo also hides the terminal's text-composition preedit overlay. Output processing currently supports newline to carriage-return/newline translation. The line discipline retains at most 4096 bytes. New ordinary bytes that cannot fit are discarded, while configured editing and interrupt characters remain effective.

`TTY_ATTRIBUTES_NOW` applies a set immediately. `TTY_ATTRIBUTES_DRAIN` waits behind previous output, which is synchronous in the current implementation. `TTY_ATTRIBUTES_FLUSH` also discards queued input before applying the attributes. Attribute changes reject pending reads so callers can retry under the new mode. `TTY_FLUSH_INPUT` discards both TTY and upstream terminal input and rejects pending reads. `TTY_FLUSH_OUTPUT` waits behind prior output. There is no separate output queue to discard.

The configurable interrupt character terminates the selected foreground process when signal processing is enabled. If a controller has selected a PID but has not yet supplied its process capability, the interrupt is remembered until attachment. With no foreground child, the character is delivered to the controller as input. The shell disables canonical processing and echo while its own line editor is active, then restores its saved attributes for a foreground program and returns to editor mode afterward. Copy and paste remain shell editor actions.

## Foreground transitions

The controller calls `BEGIN_FOREGROUND` with a prepared child PID before starting it, then calls `ATTACH_FOREGROUND` with a process capability after launch. A monitor notices a terminated foreground process. Explicit restoration and monitor cleanup pause ingestion, discard input on both sides of the terminal boundary, reject pending reads, and release the process capability. An input epoch prevents an outstanding terminal read from carrying old bytes into a new foreground generation.

## Exclusive ownership

A trusted holder of owner rights can request a lease by directly delegating a read proof of its own process. The TTY validates that proof against the caller, saves the current attributes, clears queued input and pending reads, and returns a nondelegable lease bound to the caller PID. While it is active, all operations through ordinary TTY grants return unavailable. The owner uses the lease for input, output, and attributes. A second owner cannot acquire a lease until the first ends.

Interrupt delivery is serialized with ownership transitions and checked against the input epoch and attribute generation. Acquiring a lease clears a pending foreground interrupt; an interrupt received under the lease belongs to its owner instead of the foreground process.

Releasing the lease, dropping its last grant, or terminating the owner restores the saved attributes, discards input, and revokes the lease. A bounded monitor checks for owner or lease loss. A failed acquisition reply rolls the lease back. Terminal rendering, existing screen contents, selection, and clipboard contents are not saved as part of the attribute snapshot. The login frontend uses a lease for each name or password prompt, disabling echo for passwords. The shell waits through temporary TTY unavailability and redraws an unfinished command after the lease ends.

Init routes service output through an output Stream that switches to the TTY when it is ready. It drains writes to the former direct terminal destination before marking the TTY ready. During exclusive access, ordinary service output is rejected rather than sent around the TTY. Terminal and TTY diagnostics use the serial fallback to avoid calling themselves recursively.

This native interface implements a useful termios-inspired subset. POSIX compatibility, terminal job-control signals beyond interrupt, and multiple TTYs are outside the current implementation.

Continue with [concurrency and failure handling](concurrency-failures-and-tests.md) or return to the [chapter index](index.md).
