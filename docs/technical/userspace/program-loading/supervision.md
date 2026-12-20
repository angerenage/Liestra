# Supervision and restart

`supervisor_run()` in `userspace/programs/init/src/supervisor.c` is a fixed event-driven state machine. It supervises the registry, context manager, VFS, bootfs, terminal, TTY session, userspace loader, input manager, keyboard controller, text input, device manager, Identity Manager, Session Manager, time service, and shell.

## Process state

Each `struct supervised_process` stores:

- a diagnostic description
- `STOPPED`, `STARTING`, `RUNNING`, `BACKOFF`, or `DISABLED`
- a nonzero generation counter
- consecutive restart state and the last monotonic start time
- the current process capability

`process_begin_launch()` increments the generation and enters `STARTING`. `process_started()` installs init as the kernel guardian, spawns a detached monitor, enters `RUNNING`, and records its monotonic start time. If guardian or monitor creation fails, init kills and waits for the child before scheduling a restart.

`DISABLED` is used for terminal-dependent processes when no framebuffer terminal exists. There is no public operation that changes these states.

## Private event channel

Init publishes one private control object to its own PID with `CAP_CALL`. Detached worker threads send fixed `struct supervisor_event` messages through that object.

There are three worker roles:

- `monitor_process()` blocks in `process_wait()` and reports wait status and exit code
- `retry_process()` completes the full backoff delay and reports a launch or monitor retry event
- `monitor_registry()` waits on a Signal used by registry watches and reports that availability may have changed

Dispatch requires the control object ID, init's own caller PID, call rights, and the exact event size. Generation mismatch makes a stale process or retry event a successful no-op. This prevents an old monitor from changing a replacement process's state.

Registry notifications are hints. The event contains no service identity or counter. The main loop reevaluates every pending readiness condition after any notification.

A failed process wait is not an exit. Init retains the process capability and running state, waits 250 ms, and installs a replacement monitor for the same process and generation. A process that exits during that interval is joined by the replacement monitor. A non-interruption sleep failure is reported to the main loop and terminates supervision instead of leaving a process permanently in backoff.

## Startup dependencies

The main loop starts the context manager after the registry, then creates the initial and input contexts before proceeding:

1. Start VFS from a boot module, retain its mount context, and verify that opening `/` returns a directory.
2. Start bootfs with the kernel module provider and the VFS context. Discover its context-scoped service and mount it at `/`.
3. Start the framebuffer terminal when available, validate its ready Signal and capability, and switch init output to it.
4. Load `/boot/system.yaml` from bootfs.
5. Start the userspace loader from a boot module and wait indirectly for its registry advertisement.
6. Start the identity manager from a boot module, reload `/boot/boot_identities.yaml`, and bind the initial and input contexts to their respective groups.
7. Start the device manager from `/boot/device_manager.elf` once the identity manager, loader and VFS are available.
8. Wait for configured filesystem services, pivot the root when configured, and mount remaining filesystems.
9. Reload the complete identity catalogue and start the Session Manager after the persistent root is available.
10. Ask the device manager to replace the boot driver catalog with `/etc/drivers.yaml`.
11. Start the installed input stack.
12. Start the installed TTY session when a terminal exists, switch the shared output Stream to the TTY, and drain earlier direct terminal writes.
13. Start the login frontend once the Session Manager, text input and TTY session are ready. Login starts the shell inside the authenticated session.

The source order is not the dependency order by itself. Guards such as `driver_catalog_updated`, service availability, and per-process state defer later branches until prerequisites are true.

## Readiness

A successful process launch means only that its main thread started and a monitor exists. Separate checks establish readiness:

- VFS must advertise and successfully open `/`
- bootfs must advertise before it can be mounted
- TTY session, text input, loader, and device manager availability are observed through registry watches or acquisition attempts
- terminal readiness is reported to init through a private Signal and directly delegated capability
- Session Manager startup requires an authenticated ready Signal with the expected environment and full manager grant, followed by successful authenticator installation
- configured filesystem services can remain absent while init waits

Init does not require explicit readiness from input manager, keyboard controller, or login. Their process state and downstream service checks provide the current ordering.

## Exit and restart

Every completed process wait, including exit code zero, schedules a restart. The delay starts at 250 ms, doubles through 500 ms, 1 second, 2 seconds, and reaches a 4 second cap. An interrupted delay restarts the full wait rather than launching immediately. Eight consecutive restart attempts are allowed for most services, exceeding that limit terminates supervision with an error. Session Manager retries continue at the capped delay. A successful login exit resets its restart history before the next login is started.

A process that remains running for at least 30 seconds is considered stable. Its next completed wait resets the consecutive restart history before scheduling the replacement. Short runs and failed launches retain the existing history, so crash loops continue through the backoff sequence.

An exit clears subsystem-specific readiness:

- registry loss clears all registry-dependent readiness, returns init output to serial, and terminates the remaining running entries before registry restart
- context manager loss clears the initial and input contexts and restarts their dependent services
- VFS loss resets root and configured mount progress plus driver-catalog activation
- bootfs loss clears its mounted state
- terminal loss returns init output to serial, revokes its capability branch, and clears terminal readiness
- loader, input, TTY, text-input, device-manager, and login exits clear their own started flags, TTY loss routes shared output back through the terminal while it is available
- device-manager loss also clears driver-catalog activation

The dependency policy also selects running transitive dependents for termination. Terminal loss stops the TTY session and login. Input-manager, keyboard-controller, or text-input loss stops the downstream input chain and login. Identity-manager loss stops the device manager, the installed input chain, Session Manager and login. Device-manager loss stops the installed input chain, Session Manager and login. VFS loss stops bootfs, the device manager, installed input chain, Session Manager and login, while the loader remains alive because it does not require the running VFS service after startup. Session Manager loss stops login. Registry loss selects every other running entry because all service discovery state belongs to the failed process.

For each Session Manager generation, init retains a revocable environment branch and a dedicated child domain of the host environment domain. On a startup failure, manager exit, dependency loss or configured mount change, init invalidates the authenticator, revokes the environment branch and requests termination of that domain before starting another generation. A failed cleanup retains the necessary capabilities and prevents restart. The manager's process domain termination request is asynchronous.

Each terminated dependent reports through its existing monitor and enters the normal bounded restart policy. Launch guards require provider readiness again, including Session Manager, terminal, TTY-session, and text-input readiness for login, so a completed backoff cannot bypass dependency recovery. Login closes the session after the shell exits; a lost login frontend is detected by the Session Manager, which terminates the session domain.

If init cannot create a worker, receive or reply on its control channel, wait on activity, or complete a required setup action, `supervisor_run()` returns failure. There is no outer supervisor that restarts init. Kernel guardian records terminate its supervised children when init itself is destroyed, so they cannot continue without restart coordination.

Continue with [configuration and mounts](configuration-and-mounts.md) or [failure handling and tests](concurrency-failures-and-tests.md).
