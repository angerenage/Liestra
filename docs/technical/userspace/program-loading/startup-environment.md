# Startup records and runtime entry

`include/base/startup.h` defines two copied startup records. The kernel supplies `struct init_startup_info` only to init. Every other current executable receives `struct process_startup_info` from init or the userspace loader.

## Init entry

`_start()` in `userspace/programs/init/src/init_crt0.c` clears BSS and validates:

- a complete fixed header
- a nonzero initial heap interval
- valid memory-allocator and kernel-resource capabilities
- an exact consecutive argument payload

For zero arguments, both argument offset and size must be zero and the record cannot have trailing bytes. Otherwise the argument data must immediately follow the header and occupy the rest of the record. `init_arguments_valid()` requires exactly `argc` NUL-terminated strings with no trailing bytes.

Init acquires the serial kernel resource before initializing the ordinary userspace heap. The validated capabilities and borrowed argument bytes are retained in `struct init_state`. Init does not create an `argv` pointer array until `init_arguments_vector()` needs one for the device manager.

Failure before `main()` exits with `PROCESS_EXIT_SYSTEM_INVALID_STARTUP` or `PROCESS_EXIT_SYSTEM_RUNTIME_INIT_FAILED`. There is no recovery path for an invalid first-process record.

## Ordinary process entry

`_start()` in `userspace/runtime/crt0.c` performs this sequence:

1. Clear BSS.
2. Validate the fixed header, initial heap, and allocator capability.
3. Install `startup->registry_cap` and `startup->context_cap` in the runtime.
4. Initialize the userspace heap.
5. Call `runtime_startup_unpack()`.
6. Install standard streams, the working-directory capability and the optional publication authority.
7. Call `main(argc, argv, capc, capv)`.
8. Free the allocated `argv` pointer vector and exit with `main()`'s result.

The loader prepends the name supplied during LOAD as `argv[0]`, the remaining entries are the arguments passed in RUN. This is the process name chosen by the launcher and need not be a filesystem path. Bootstrap launch uses the boot-module name. Init remains an exception: its kernel-supplied arguments contain only unrecognized kernel command-line tokens.

The startup bytes themselves reside on the new main thread's user stack. Argument strings and application capability IDs remain borrowed from that block until process exit. Only the `argv` pointer array is allocated.

## Positional capabilities

The first five startup capability slots have fixed meanings:

| Slot | Runtime destination |
|---|---|
| `PROCESS_STARTUP_CAP_STDIN` | standard input Stream |
| `PROCESS_STARTUP_CAP_STDOUT` | standard output Stream |
| `PROCESS_STARTUP_CAP_STDERR` | standard error Stream |
| `PROCESS_STARTUP_CAP_WORKING_DIRECTORY` | raw filesystem directory |
| `PROCESS_STARTUP_CAP_REGISTRY_PUBLICATION` | optional registry publication authority |

Invalid IDs represent unavailable resources. `runtime_startup_unpack()` removes these five slots from the `capv` passed to `main()` while preserving invalid application slots and their order. Publication authority is transferred only through an explicitly populated slot, not inherited by the loader.

The unpacker requires `capv` to start immediately after the header. Arguments must start immediately after the capability array and consume the remaining bytes. `argc` must fit `int`. These checks prevent offsets from describing overlapping or unvalidated startup data.

## Heap authority

Both entry paths call `runtime_heap_init()`. The initial mapping was created while loading the executable. Later growth uses the delegated memory-allocator capability and the process AddressSpace. The runtime drops the unused process and main-thread grants returned while discovering that AddressSpace. It retains the AddressSpace and allocator grants after successful initialization. Failed initialization releases acquired authority and resets the configuration for retry. Growth Mapping grants are tracked and retained for process lifetime, while contraction of a live heap is not implemented.

Bootstrap children receive allocator rights including `CAP_DELEGATE` from init. Userspace-loader children receive call, read, and allocate rights without delegation. The loader needs delegation on its own allocator grant so it can supply restricted allocator grants to prepared processes.

## Standard output during startup

`output_stream_create()` in `userspace/programs/init/src/output_stream.c` exposes a write-only Stream for init and supervised services. It initially forwards writes to init's raw serial capability. Setup publishes the Stream and starts its detached server thread, then releases temporary process identity grants.

Init installs this Stream as stdout and stderr and delegates it to early children. When the terminal becomes ready, init switches the Stream's destination to the screen, including for children launched earlier. Once the TTY is available, init routes the Stream through it and waits for prior direct terminal writes to finish. Later interactive programs use the TTY directly. If the TTY exits, init returns the Stream to the terminal while the TTY is restarted; terminal or registry loss returns it to serial. Terminal and TTY diagnostics use serial to avoid a recursive output call. Systems without a framebuffer keep serial output and disable the terminal-dependent TTY session and shell.

The Stream protocol and standard I/O adapters are implemented in `userspace/include/runtime/stream.h`, `userspace/runtime/stream.c`, `userspace/system/display.c`, and `userspace/runtime/stdio.c`.

Continue with the [loader protocol](loader-protocol.md) or [init launch paths](init-launch-paths.md).
