# Terminal input conversion

`userspace/programs/terminal/src/input.c` connects retained input services to the terminal's readable byte Stream. It has separate text and pointer workers so pointer discovery does not block keyboard input.

## Worker startup and reconnect

`terminal_input_create()` allocates a 64 KiB byte ring and creates a capacity Signal. `terminal_input_start()` starts joinable text and pointer threads. The server retains their thread capabilities and cancels and joins them during normal cleanup.

Each worker discovers and acquires its service in the terminal's input context. It verifies the selector, owner, and rights, reads metadata, and acquires the event Signal. The text worker obtains a checkpoint before installing a connection and starts at that sequence, the pointer worker starts at the current newest sequence. Events retained before connection or reconnection are skipped.

Unavailable services and lost grants cause a 100 ms retry. While idle, the text worker polls its Signal and periodically checks the service capability, so a disconnected service cannot leave it sleeping indefinitely on an old Signal. A worker that cannot continue outside normal shutdown terminates the terminal process so init can restart the complete service.

## Text frames to bytes

The text worker reads complete text-input frames. A gap clears the preedit overlay and local composition identity. `process_text_events()` reconstructs chunked action text and handles:

- reset by clearing matching preedit state
- preedit by replacing or removing the terminal overlay
- commit by appending UTF-8 bytes unless a key action already handled the frame
- logical keys by emitting terminal control bytes or escape sequences

Delete-surrounding actions are ignored because a sequential terminal Stream cannot express edits around an application cursor.

Cursor and function keys use legacy xterm-style sequences where available. Modified nontext keys and modified text shortcuts use CSI-u. Alt text can use an ESC prefix. Control plus a supported ASCII label maps to the conventional control byte.

Control combinations become ordinary control bytes. The TTY line discipline interprets its configured interrupt character when signal processing is enabled. The shell's own line editor handles its copy and paste shortcuts while in editor mode. Clipboard paste is not bracketed-paste encoded.

## Byte buffering and blocking reads

`terminal_input_read()` services data immediately when the ring is nonempty. Otherwise it retains the call ID and requested size in a 64-entry pending-read queue. Publication waits on the capacity Signal until a complete byte batch fits, appends it, then replies to queued reads and consumes the returned bytes. Reads and discards notify blocked publication after releasing capacity.

Init grants terminal Stream authority to the TTY session. The terminal is not advertised in the registry. Ordinary clients use the TTY for metadata, clipboard, and Stream operations. Consumed and discarded terminal input bytes are cleared from the ring.

`TERMINAL_OP_DISCARD_INPUT` advances the input generation, empties the ring, clears the preedit overlay, and replies unavailable to every pending read. A publisher checks the generation both before writing and after waking for space, so a fetched frame or blocked writer from the previous generation cannot publish afterward.

The discard also obtains an upstream checkpoint before it completes. Its text sequence becomes the new cursor, and frames belonging to compositions already in progress at the checkpoint are suppressed through their completion. Suppressing the entire frame also suppresses a logical key action that would otherwise emit bytes from the old composition. The shared text and device histories remain intact for other consumers. If the checkpoint or connection fails, the terminal retires that connection and obtains a fresh checkpoint on reconnection before it publishes again.

The TTY session uses this boundary before changing foreground or exclusive ownership. The TTY also controls whether a text-composition preedit overlay is shown, so disabling echo hides it.

## Pointer frames

The pointer worker reads directly from the input manager. It accepts pointer-class relative X and Y axes, vertical wheel movement, and the primary button. Values from one source and one frame are accumulated before applying them.

Wheel movement scrolls three terminal lines per input unit. Relative motion clamps the software cursor to the framebuffer. Primary-button press starts a selection, motion updates its focus, and release completes it. Source removal, reset, or a history gap cancels the active pointer gesture.

The terminal does not consume absolute pointer axes, horizontal scrolling, secondary buttons, touch, or game-controller input.

Continue with [TTY session and foreground ownership](tty-session.md) or [failure handling and tests](concurrency-failures-and-tests.md).
