# Processes and connections

[Usage index](../usage.md)

## On this page

- [Inspect socket state](#inspect-socket-state)
- [Retain a process lifetime](#retain-a-process-lifetime)
- [Process-scoped socket snapshots](#process-scoped-socket-snapshots)
- [TCP table measurements](#tcp-table-measurements)
- [Read the cached socket path MTU](#read-the-cached-socket-path-mtu)

## Inspect socket state

Enable `socketInfo` and call `system::sockets::listSockets(family, protocol, timeout, maxRecords)`. Select ipv4/ipv6 and tcp/udp explicitly, with a nonzero deadline and 1..=16384 record limit. Each call queries one native table; combining calls is not a globally atomic network snapshot.

### Linux socket tables

The current Linux backend uses NETLINK_SOCK_DIAG in the caller's network namespace. Host service sandboxes must permit AF_NETLINK; denied access remains a native error. Records provide local/optional remote endpoint, TCP state where applicable, native state code, interface binding and available native socket identifiers/credential UID.

Connected UDP peers are retained. An absent UDP peer does not mean no datagrams were exchanged. An interface binding is not a measured egress route, and missing endpoint scope remains unknown. Future/native unknown TCP state codes are retained, rather than relabelled established or closed.

Kernel errors, malformed/unexpected replies, dump interruption and queue overrun return errors. The deadline applies across the native query/read/decode path, with bounded datagram/aggregate bytes.

If more rows exist than the requested limit, the result sets truncated=true. An empty successful table means the native dump completed; it does not mean all processes/namespaces or prior connections were observed.

Native cookies/inodes are not permanent application identities. The Linux proof checked cookies against SO_COOKIE on live sockets, but no BPF collector correlation or cross-reboot identity promise follows from that. Credential UID is not a PID, current process owner or evidence of exclusive ownership; missing inode/UID evidence is not replaced with zero.

This operation performs no PID scan, packet capture, DNS lookup, probe or settings change. It does not report transferred bytes or connection history.

Run `cargo run --features socketInfo --example sockets --offline` for count-only output. The Linux native tests exercise TCP listener/client/server and connected/unconnected UDP across IPv4/IPv6, socket-cookie identity and explicit record truncation. The IPv6 fixture reports unavailable on hosts that lack that native capability, so check its output before claiming IPv6 verification.

The Windows socket backend below is implemented but native execution remains pending. On macOS, `listSockets` returns `Unsupported`. Use [visible-process scanning](#explicit-process-socket-batches) for a bounded connection view.

### Windows socket tables

Windows socket snapshots use GetExtendedTcpTable/GetExtendedUdpTable with owner-PID table classes. IPv4/IPv6 addresses, ports, TCP state and IPv6 endpoint scope are retained. Listener remote fields are undefined in the native API and are not presented as peers.

Windows UDP tables do not expose connected peers, so remoteEndpoint remains None even for connected sockets. Native cookies/inodes/UIDs are not invented.

processAssociations contains reported nonzero PIDs tagged nativeTablePid. This is observation-time table evidence: it does not establish process start time, all descriptor holders, the calling process of a network operation or exclusive ownership. PID zero and uncollected associations stay unknown. **Linux socket snapshots currently do not scan processes.**

Windows table buffers are capped at 16 MiB and three allocation attempts, with checked row counts/offsets and explicit output truncation. Native calls are synchronous and cannot be cancelled by this adapter; it checks the deadline before and after calls and while translating. A call that finishes late returns TimedOut, but the wrapper cannot guarantee prompt return from an in-flight native call. Use a worker thread.

## Retain a process lifetime

Enable `processInfo` and use `system::processes::openProcess(processId)`. A successful result owns an opaque native handle or exit monitor; its descriptor/handle is configured to close on exec or be non-inheritable. `identity()` returns the captured PID and native start marker; `isRunning()` checks whether that retained process has exited, rather than looking up the PID again.

It means alive, including stopped/suspended processes, not currently scheduled on a CPU. Dropping the handle releases it. No signal, termination, injection or memory-reading operation is exposed.

Linux requires pidfd support and readable kernel procfs metadata. It checks procfs origin, the PID/start field and pidfd target namespace before accepting the marker. Process names are not returned or logged; parsing handles names with spaces, parentheses and non-UTF-8 bytes. The native start value uses linuxProcStartTicks and the reported clock frequency.

It is coarse, time-namespace-relative data, not an exact nanosecond identity.

Windows opens a non-inheritable limited-query/synchronize handle, captures creation FILETIME and uses the retained handle for exit checks. windowsFiletime100ns values count 100 ns units from the native FILETIME epoch. Different bases/boot or namespace contexts must not be compared or converted into a supposedly exact common process ID. Identity data alone does not retain the native object.

Opening a PID from a prior socket row does not prove it is still the process represented by that row: it may have exited and the PID may have been reused before openProcess. This API does not promote nativeTablePid into verified socket ownership, an operation actor or an exclusive owner. Native permission/unsupported errors are retained; it never requests elevation or falls back to PID-only identity.

Reads are blocking worker-thread operations with bounded metadata size, not a whole-operation cancellation guarantee.

## Inspect one process's socket descriptors

With `socketInfo`, call `system::sockets::listSocketDescriptors(processId, timeout, maxRecords)` on a worker thread. It returns a bounded list of descriptor numbers belonging to sockets visible through that native process query. It does not enumerate every process.

Linux checks that procfs and the caller PID namespace match, then reads kernel procfs through an opened directory; macOS uses the public `proc_pidinfo` descriptor-list operation.

Windows currently returns Unsupported for this operation; its socket-table PID API remains separate.

Results retain duplicate socket descriptors rather than assuming one descriptor equals one connection. Linux returns the procfs inode for each socket descriptor. macOS descriptor-list rows do not expose an inode and return None. There are no file paths, process names, packet contents, endpoint addresses, byte counters or retained native descriptors in this result.

The library never logs/persists the scan or asks for elevation. Native access restrictions and failed/racing reads return errors instead of becoming empty success.

The query scans at most 65,536 descriptor rows and returns at most the requested 1..=16,384 socket records. `truncated` means the output/scan bound was reached; even an empty truncated result is incomplete. macOS conservatively marks a completely filled native buffer truncated. These are snapshots with PID/descriptor reuse races, not process-generation or exclusive-owner proof; a Linux inode match does not prove association with an earlier socket table. No scan automatically joins these records to accounting.

Nonzero representable deadlines are checked before/after native work and during the Linux scan. Blocking filesystem/native calls cannot be forcibly cancelled; elapsed time may exceed the deadline.

Linux self-query tests verify TCP/UDP sockets, duplicate descriptors sharing an inode, exclusion of an ordinary file, and output truncation. macOS native ABI compiles; field/size translation fixtures run on Linux, but actual macOS behavior remains unverified. Full macOS endpoint table inspection is still Unsupported.

Run `cargo run --features socketInfo --example descriptors --offline` for an ordinary-account self-query that prints counts only. On macOS run `cargo test --features socketInfo --test descriptors --offline` to verify the native self-query without scanning other users. Stop on native permission errors rather than using sudo to hide them.

## macOS process exit monitors

`processInfo` uses public `proc_pidinfo(PROC_PIDTBSDINFO)` metadata and a private `kqueue` EVFILT_PROC/NOTE_EXIT registration. It reads start metadata before and after registration, rejects changed markers or already-exited targets, validates the registration receipt and retains the exit monitor.

`isRunning()` polls that monitor without reopening the PID. Exit is latched under a lock so repeated or concurrent checks cannot consume an exit and later report the old process alive. No kill, debug/task port, process name, memory or image access is exposed.

The marker basis is macosBsdStartMicroseconds, with 1,000,000 representation units per second. This is native BSD start-time metadata, not a boot-unique ID or proof of microsecond clock accuracy. No private unique-ID APIs are required. Registration and metadata are separate native calls, not an atomic generation query, and a later process open cannot establish ownership of an earlier socket.

Permission, visibility, sandbox and process-exit races may return native errors. Calls are synchronous without a whole-operation deadline.

## Inspect a macOS process socket

With `socketInfo`, `system::sockets::getProcessSocket(processId, descriptor, timeout)` reads one descriptor through public libproc. It returns provider, queried PID/descriptor, IP family, protocol, native socket family and the shared socketRecord with TCP/UDP endpoints and TCP state.

Use listSocketDescriptors to discover visible descriptors separately. Linux has the procfs/INET_DIAG adapter described below. Windows returns Unsupported for this operation; its existing socket tables remain available. Global macOS listSockets is still Unsupported.

The association basis is nativeProcessDescriptor: an observation-time PID/descriptor association, not exclusive ownership, process generation or history. Descriptor reuse can race with separate enumeration or process open. Missing peer remains None; unconnected UDP has no TCP state. Unknown native TCP state stays unknown alongside its number.

A native IPv6 socket using IPv4 endpoint storage reports logical IPv4 endpoints while retaining nativeFamily. Opaque kernel/socket/control-block handles, buffer contents and names are never exported. No inode/cookie, UID or interface is invented.

Scoped IPv6 uses a checked read of the native embedded-scope mode, with a second socket query bracketed by stable mode reads. Embedded zone bits are removed from the address and exposed as scopeId when nonzero. Mode-read errors or detected changes fail explicitly; non-embedded mode leaves scope unknown rather than guessing.

Native reads are snapshots, not atomic with mode changes. Deadlines are checked around native calls; kernel work may return late. Non-IP/unsupported socket kinds return Unsupported; native failures remain errors.

## Inspect a Linux process socket

The same `getProcessSocket(pid, descriptor, timeout)` operation opens an anchored procfs descriptor directory, reads that descriptor's socket inode and searches bounded INET_DIAG family/protocol tables in the calling thread's network namespace. It re-reads the descriptor inode before returning a match.

No descriptor is duplicated, no other namespace is entered, and no process or socket is held alive.

The result basis is nativeDescriptorInodeMatch, distinct from macOS's direct nativeProcessDescriptor query. This is an observed inode association; matching reads do not prove continuity through every instant or establish exclusive/historical process ownership. The library does not silently join an earlier socket row to a processHandle.

Native socket cookie, inode and credential UID retain their original table meanings.

Each queried table is limited to 16,384 rows and the existing 16 MiB input bound. At most four family/protocol tables are searched, under one deadline; the search stops at a unique match in a complete queried table. Truncation or ambiguous matches fail. A changed descriptor inode returns Interrupted; native permission/exit/metadata failures stay errors.

NotFound means absent from the supported named TCP/UDP tables searched here, not proof the descriptor was never a socket. An unbound socket, Unix/raw socket or socket living in another network namespace may have no match. Unsupported IPv6/native queries can also fail; no empty fallback is manufactured. Regular files are Unsupported.

## Native process executable locations

With `processInfo`, `openProcess(pid)?.image()` returns `processImage { identity, path, provider }` for the retained process handle. A process observed stopped is rejected; native permission/unavailable-data errors remain errors. The path is display metadata, not a signature, content hash, package identity or retained executable-file handle.

A process can execute another image while retaining PID/start identity. A privileged policy operation must resolve and authorize its own native application target rather than treating this snapshot as an immutable identity.

Linux uses pidfd target/start-marker checks around an anchored procfs executable-link read, capped at 64 KiB. Link text remains native, including ` (deleted)` and possible non-filesystem names; nothing strips that suffix or reopens/canonicalizes the result.

Windows queries the retained limited-query process handle using Win32 image-path format with a 32768-unit UTF-16 cap. macOS brackets `proc_pidpath` with its existing start-marker and retained-exit checks, using the native maximum path buffer. All retain native path encoding, including non-UTF8 Unix bytes and Windows UTF-16 units.

These are best-effort snapshots, not atomic exec-generation proof or historical socket attribution. Calls are synchronous and may block; use a worker.

## Process inventory

Feature `processInfo` adds `system::processes::listProcesses(timeout, maxRecords)` for bounded numeric PID candidates: Linux verified procfs, Windows K32EnumProcesses and macOS libproc. Bounds are a positive cooperative deadline and1..=16384 output records. PID0 is omitted; returned candidates are sorted and deduplicated.

A native full buffer or scan/output bound sets `truncated`; visibility restrictions and process churn can still hide processes even when false. Linux scans at most65536 directory entries. This reads no target image, command line, environment or socket payload and opens no target process handles.

Candidates can exit or be reused immediately. Use `openProcess` to obtain current native lifetime evidence; a later handle cannot prove identity at the earlier snapshot time. PID lists do not establish socket ownership, events or complete global history. Synchronous native/filesystem work can exceed the deadline; late results are rejected.

Snapshot Debug contains numeric PIDs, so apply the host's privacy policy before logging.

macOS uses libproc declarations available in the SDK but labeled private and subject to change by Apple. Native macOS ABI/runtime qualification remains required. Windows/macOS sources compile here; runtime verification is pending. Run `sh tests/native/process-list.sh` on Linux/macOS or `tests/native/process-list.ps1` on Windows after fetching locked dependencies.

The gate is read-only and requires no administrator approval; it expects at least two visible processes and fewer than16384 to check truncation and caller visibility.

## Process-scoped socket snapshots

Feature `processSockets` enables `processInfo` and `socketInfo`, adding `system::sockets::listProcessSockets(&processHandle, family, protocol, timeout, maxRecords)`. Retain a handle from `openProcess`; the query checks that process is live before and after acquisition. It returns the handle's identity alongside a socket snapshot.

Positive deadline and1..=16384 output bounds apply. Permission/native failures remain errors; process exit rejects the result. These checkpoints cannot pin descriptors, prevent exec/socket transfer or prove exclusive/historical ownership.

Linux joins one current-network-namespace INET_DIAG table with the process's procfs socket inodes and compares descriptor/inode lists before/after, rejecting detected churn. It does not enter the target's network namespace: sockets elsewhere may be absent.

Windows filters native table PID associations, preserving their evidence basis; it does not enumerate descriptors. macOS reads libproc descriptor details and compares descriptor-number lists before/after. Unsupported descriptor decoding increments `unclassifiedDescriptors`; permission/race errors fail the query.

This count is only the examined prefix when truncated. Descriptor reuse without changed numbers can escape macOS's comparison.

Each provider scans at most16384 socket descriptors/table rows before output filtering, with underlying existing byte/scan limits and cooperative deadline. Native incompleteness remains `truncated` even if few requested-process rows survive. Missing rows do not establish no traffic; these are snapshots without byte counters, events or connection history.

Linux/macOS preserve descriptor association evidence; Windows preserves table PID evidence. `unclassifiedDescriptors` is absent for table-join providers. Snapshot Debug contains endpoints/PIDs and should not enter ordinary logs.

## Owned TCP connection information

Optional tcpInfo exports system::tcp::getTcpInfo(&tcpStream, timeout). It reads the caller-retained std TCP stream without sending data, scanning other processes, enabling EStats collection or changing socket options. A positive representable cooperative deadline is required; synchronous native work can return late, and late results are rejected. Other threads and the remote peer can still change connection state.

The result includes an explicit tcpInfoBasis, raw nativeState, native estimated/smoothed roundTrip and optional sentBytes/receivedBytes/retransmittedBytes counters. Each present counter carries its native bitWidth. Missing fields in an older native prefix stay None; reported zero stays Some(0).

Do not combine providers as one billing/payload/wire accounting basis. Linux exposes TCP_INFO tcpi_bytes_sent/received/retrans when present; Windows exposes TCP_INFO_v0 BytesOut/BytesIn/BytesRetrans, with retransmission count widened from its native32bit value; macOS exposes public TCP_CONNECTION_INFO txbytes/rxbytes/txretransmitbytes.

Keep provider, stream lifetime, resets and wraparound explicit when deriving deltas.

RTT uses Linux microseconds, Windows microseconds and macOS milliseconds. Native zero can mean no meaningful estimate; it is not proof of zero network latency. No throughput, process-wide traffic, UDP statistics, packet history, exclusive ownership or remote application health is inferred.

Linux uses a bounded512byte UAPI buffer and validates field presence. Windows uses socket-local SIO_TCP_INFO v0, requiring Windows10 version1703/Server2016 or later; native unsupported/errors remain errors without fallback to enabling collection. The output is decoded as bytes so a native BOOLEAN is never assumed to be a valid Rust bool. macOS uses the public C byte offsets, avoiding the cached libc mirror's expanded bitfield layout; its SDK ABI gate must pass before native qualification.

Native counters are read-only connection evidence, not a replacement for privileged global traffic collection.

## TCP table measurements

Optional tcpConnections enables tcpInfo/socketInfo and adds system::tcp::listTcpConnections(family, timeout, maxRecords). On Linux it requests INET_DIAG_INFO in the current network namespace and returns socket identity/endpoint metadata plus optional tcpStreamInfo in each native dump row. Missing attributes stay None, including states where native TCP information is unavailable.

Duplicate, malformed or oversized info attributes fail the query rather than supplying ambiguous measurements.

The existing socket-dump deadlines, kernel reply identity checks, interruption/error handling, a 1 MiB datagram limit, a 16 MiB aggregate limit, and an output limit of 1 to 16,384 records remain. TCP info attributes are bounded to 4,096 bytes before translation. Truncation means incomplete output.

No process scan, network-namespace switch, packet capture, settings change, active connection or application payload is supplied by this query.

Counters retain the Linux TCP_INFO basis described above. Socket cookies/inodes are native observation identities, not permanent identifiers or proof of current/exclusive process ownership. A table row and its info come from one dump response, but native fields can still be sampled as connection state changes.

Use explicit process/lifetime evidence for attribution; these rows themselves have no PID association.

Linux controlled IPv4/IPv6 checks track the same nonzero socket cookie across a4096byte transfer and observe the sent counter increase; query bounds and native output truncation pass. Existing metadata-only socket queries remain compatible. Windows/macOS return Unsupported for this global table-measurement query; their owned-stream getTcpInfo API remains separate.

Source/native feature differences are exposed through inspectionOperation::tcpConnectionInfo.

## Process-associated TCP measurements

Feature processTcpInfo combines tcpConnections/processSockets and adds system::tcp::listProcessTcpConnections(&processHandle, family, timeout, maxRecords).

Linux returns the retained process identity plus measured TCP socket rows associated through native descriptor inodes. It checks process liveness before/after and compares descriptor/inode snapshots around acquisition, returning Interrupted when detected descriptors change. Exit, permission and native failures remain errors.

The Linux provider still reads the caller's current network namespace; it does not enter the target's namespace or scan arbitrary namespaces. Descriptor scans and native table acquisition each retain their existing bounded/partial semantics, including global-table truncation even if few matching rows remain.

Output is1..=16384 records under a positive cooperative deadline. Native measurement basis, cookie/inode identity, missing counters and widths remain unchanged. The result supplies nativeDescriptorInodeMatch association evidence; it does not silently promote that to exclusive ownership.

A process can inherit, share, pass or close a socket, and undetected ABA descriptor changes remain possible. Socket-lifetime byte counters can include traffic from before this process held it or bytes sent by another holder. These are process-associated measurements, not exact per-process causal accounting; do not add shared sockets across processes as if every total were independent.

Per-query process identity does not pin descriptors or prove the same mapping in earlier samples.

## Explicit process socket batches

With `processSockets`, `system::sockets::scanProcessSockets` queries 1–256 retained process handles in input order with one cooperative deadline and a total limit of 1–16384 returned rows. Each attempt preserves its identity and result, including native errors. Inspect per-process truncation and unclassified metadata even when the stop reason is `allAttempted`.

Duplicates remain separate; cross-process rows are not unique socket identities. No discovery, elevation or global table fallback is performed. Native calls can overrun the deadline; late successes are rejected. Debug summaries omit identities, endpoints and native error messages. For explicit macOS discovery, `scanMacosVisibleProcessSockets` inspects at most 1–256 process IDs from libproc inventory under one deadline.

Linux and Windows return `Unsupported`; their per-process implementations reread native global tables and this scan does not use them. Its result exposes inventory provider/truncation, per-PID open/query failures, remaining candidates from that inventory, and whether the scan stopped at a process limit, record limit or deadline.

Remaining candidates do not include processes omitted by a truncated inventory. This is a bounded visible-process descriptor scan, not a global kernel socket table or proof of system-wide coverage. Debug output omits process start identities and endpoints.

## Pin an executable image

With `processInfo`, `processHandle::pinImage()` samples and retains the executable file on Linux using a close-on-exec `O_PATH` descriptor through procfs. `processImageReference::identity()` records the sampled process lifetime; `refersToSameFile()` compares retained device/inode evidence independent of path rename/deletion.

It exposes no file-content or mutation handle. Native permission/lifetime errors remain errors; other OS backends currently return `Unsupported`. Linux compares two executable samples and returns `Interrupted` when they differ, but an exec after the comparison or exec away-and-back can escape detection.

Equality does not prove unchanged code contents, signing trust, script identity or no intervening exec of the same image. This is a building block for application policy, not executable-bound enforcement.

## Read the cached socket path MTU

With `tcpInfo`, `system::tcp::getSocketPathMtu(&stream, timeout)` reads the Linux connected socket’s cached IPv4/IPv6 route MTU in bytes through IP_MTU/IPV6_MTU. It sends no probe, preserves native errors, and rejects invalid returned lengths/values. The cached value can be stale; this does not establish the current end-to-end path MTU. Capability discovery exposes `inspectionOperation::socketPathMtu`.

**Windows.** `getSocketPathMtu` uses Winsock IP_MTU/IPV6_MTU on the connected socket and preserves WSA errors. These report the system path estimate as a DWORD; returned size and zero are validated. See https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options . Windows native execution remains pending.

**macOS.** Connected IPv6 streams use `getSocketPathMtu` via IPV6_PATHMTU (Darwin in6.h option 44), returning the MTU from ip6_mtuinfo. IPv4 returns Unsupported. Darwin caps this result at 65535; it is a native route estimate with source-routing/interface-option limitations, not a jumbogram measurement. Source: https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet6/ip6_output.c .

## Read UDP path MTU

The `tcpInfo` measurement feature also exports `system::tcp::getDatagramPathMtu(&connectedUdpSocket, timeout)`. This reuses the same native path-MTU decoder for connected UDP, preserving peer association and sending no probe. Linux/Windows support IPv4 and IPv6; Darwin supports IPv6.

Native errors from unconnected sockets are preserved. A simultaneous caller reconnecting a cloned socket can change the route during inspection.
