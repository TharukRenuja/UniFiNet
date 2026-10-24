# Windows traffic proof

This is an opt-in native test, not a production unifinet collection provider. Windows `openObservation` remains unsupported.

## Build

From the repository root, use x64 Developer PowerShell with MSVC `cl.exe` and the Windows SDK available:

```powershell
./tests/native/trace.ps1
```

The default only compiles. It prints Windows version, process bitness and source/binary SHA-256 hashes, then removes temporary compiler files. Provenance fields omit usernames and hostnames; native compiler errors can include local paths.

Only x86_64 MinGW compilation/linking and mocked decoder logic have passed here. MSVC, PowerShell, native Windows, 32-bit and ARM64 execution remain unverified. Consumer bitness does not replace each event's header flags when selecting a decoder.

## Run explicitly

Use a disposable Windows VM and an account already authorized to create the tracing session:

```powershell
./tests/native/trace.ps1 -run
```

The script never elevates, grants permissions, changes registry settings, installs services or reclaims an existing session. Native permission errors remain failures. It creates a dedicated real-time system-logger session, checks a second start collides, queries effective properties and stops only the session it created. There is no ETL file.

The workload exchanges one fixture byte over owned IPv4 loopback UDP sockets with native send/receive timeouts. A worker consumes events, then cleanup closes the processing handle and waits up to five seconds for the worker. This does not impose a hard deadline on synchronous native calls. Abrupt termination can leave the ETW session active; forced-exit/orphan-recovery testing needs separate supervision. A failed join terminates the failed proof and does not claim cleanup.

## Interpret the result

A successful run requires own-process and exact fixture-tuple send/receive matches, zero PID/endpoint/size decoding errors, successful worker cleanup and absence of the owned session after stop. Unsupported UDP event versions/opcodes are counted, never guessed.

The decoder selects only the documented version-2 IPv4 UDP provider/opcodes. TDH properties must have exact sizes: request `PID` and addresses four bytes, ports two bytes, `size` four bytes. It never substitutes header PID. Expected fixture fields are atomically published once before traffic; endpoint reads occur only after that and only for the running proof's request PID. Raw endpoints/PIDs are not printed.

| Output | Meaning |
| --- | --- |
| `ownUdpSendRequests`, `ownUdpReceiveRequests` | Request-PID matches; not historical process-generation evidence. |
| `matchedUdpSend`, `matchedUdpReceive` | PID plus source/destination address/port matches. |
| `sendNativeSize`, `receiveNativeSize` | Sums of matched events' native `size` fields, labelled `windowsUdpIpV2Size`. Not payload/wire-byte equality or Linux-counter equivalence. Native zero remains zero; missing fields and overflow fail. |
| `eventsLost`, `logBuffersLost`, `realTimeBuffersLost` | Distinct native ETW loss units, reported only after successful native queries/stops. Not lost-packet/byte estimates. |
| `schemaOverflowEvents` | Callbacks whose new metadata group did not fit the fixed 64-group inventory; separate from ETW loss. Existing groups continue counting. |

Schema output contains provider/event/version/opcode/header flags/data length and counts, including unrelated host events. It retains no borrowed event pointer or packet contents. Save console output privately with the Git revision and full command; the printed hashes identify the actual build.

A passing controlled run would not establish complete capture, exclusive socket ownership, byte-accounting equivalence, TCP/IPv6 support, throughput, crash recovery or production-provider readiness. None of the native conditions has been verified here yet.

## Local decoder regression

On Linux with Python3 and a C11 `cc` compiler:

```sh
python3 -I tests/trace.py
```

This test compiles the actual helper against mocked TDH/types in a temporary directory, without sockets, tracing or administrator access. It covers provider/version/opcode filtering, request/header PID distinction, fixture publication, tuple mismatches, property errors and native size sum/zero/overflow behavior. It does not verify Windows ABI, schema availability, native byte order, callbacks or runtime behavior. Python is confined to the test harness.

The proof and mocked TDH gate share `native/windows/property.h` for exact-sized scalar property reads. The helper borrows each event only for the call, preserves TDH errors and rejects a size mismatch before the value read. Its caller must supply a valid output buffer of the requested size. This shared primitive does not install a provider or enable a production Windows collector.
