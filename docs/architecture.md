# Project structure

One Rust crate, organized by responsibility. Cargo features enable optional capabilities; directory presence does not mean a capability is implemented.

```text
unifinet/
  Cargo.toml
  Cargo.lock
  src/
    lib.rs
    system/
      mod.rs
      interfaces.rs
      inventory.rs
      neighbors.rs
      routes.rs
      counters.rs
      timeout.rs
      sockets.rs
      processes.rs
      dns.rs
    observe/
      mod.rs
      accounting.rs
    control/
    protocols/
      mod.rs
      tcp.rs
      udp.rs
      http.rs
      websocket.rs
      tls.rs
      dns.rs
    diagnostics/
      mod.rs
    platform/
      mod.rs
      linux/
        mod.rs
        counters.rs
        dns.rs
        sockets.rs
        descriptors.rs
        neighbors.rs
        routes.rs
        netlink.rs
        processes.rs
      windows/
        mod.rs
        counters.rs
        dns.rs
        sockets.rs
        neighbors.rs
        routes.rs
        processes.rs
        model.rs
      macos/
        mod.rs
        descriptors.rs
        dns.rs
        model.rs
  native/
    linux/
    windows/
    macos/
  examples/
  tests/
  docs/
  reports/                 Local, ignored research and reference sources
```

`system` reads OS state. `observe` processes passive observations. `control` will own authorized changes. `protocols` provides standard socket operations and optional reqwest/tungstenite integrations. `diagnostics` contains explicitly requested active checks. `platform` holds private native backends; consumers should use responsibility-based public modules. `native` holds required BPF, driver or extension source when implemented. Neither directory is a replacement for service installation or native permissions.

Typed counter evidence lives in `observe::measurement`; the existing JSON engine lives in `observe::accounting` only with legacyAccounting enabled. Existing root engine exports remain available with that feature. Address-bearing interface snapshots live in `system::interfaces` behind interfaces; the original `unifinet::interfaces` path remains compatible. Native POSIX/Windows interface calls are currently supplied by if-addrs rather than copied into local OS files.

Empty planned directories use .gitkeep files so they survive checkout. They contain no fake providers or no-op APIs. Shared error/capability modules and further files are added when real implementations establish their contracts. The library does not start a daemon, elevate privileges or change OS settings at initialization.

Optional `system::inventory` supplies native link metadata and simplified route rows through getifs. Like if-addrs, its OS implementation is a dependency rather than copied into local platform directories. Full policy routing and platform controls remain unimplemented.

The optional configured-DNS API is public under system::dns. Its first native backend is private under platform/linux/dns.rs and reads systemd-resolved properties. It does not configure or install a DNS service.

Windows configured DNS uses a private IP Helper backend in platform/windows/dns.rs. The shared API retains provider identity and unavailable fields instead of claiming both providers expose identical policy. macOS uses a private public-SystemConfiguration DNS adapter; its pure address/context translation is separately testable.

Socket-table models and query validation live in system/sockets.rs. The first native reader is platform/linux/sockets.rs, using checked netlink packets. Socket snapshots do not feed accounting or claim process ownership automatically.

Windows socket enumeration lives in platform/windows/sockets.rs; its pure field translation is in model.rs. Both native socket backends share deadline validation and return common records with explicitly limited process-association evidence.

Read-only lifetime handles live under system/processes.rs, with native ownership/cleanup in the Linux and Windows backends. Process start bases stay explicit and this API does not automatically upgrade socket PID association evidence.

Explicit process socket-descriptor enumeration is separate from family/protocol socket tables. Its Linux procfs and macOS libproc backends live in descriptors.rs; it does not silently scan all processes or merge snapshots into ownership claims.

The optional neighborInfo feature exposes passive IP neighbor-cache snapshots under system/neighbors.rs, with Linux rtnetlink and Windows IP Helper backends. Native Linux readers share netlink framing, sender/deadline validation and bounded datagram reads in platform/linux/netlink.rs. The common addressFamily lives in system and remains re-exported from system/sockets for compatibility. Neighbor cache state is independent of route summaries, active discovery and policy changes.

The optional routeInfo feature reads richer native routes under system/routes.rs using Linux rtnetlink and Windows IP Helper. Its records preserve native selectors, provider-specific metadata and separate direct/multipath evidence; simplified getifs route summaries remain compatible and independent. Neither API computes policy-rule or forwarding decisions.

The optional counterInfo feature exports cumulative interface counters with explicit source/width and a monotonic query envelope. Linux reads checked link statistics attributes; Windows uses IP Helper and macOS uses the public routing sysctl interface. Interface IDs remain transient; these samples are not automatically fed into process accounting or combined into a host total.

Optional protocols/tls.rs supplies a system-verifying Rustls configuration and numeric Tokio TCP/TLS client handshake. It reuses the existing crypto/async libraries, exposes their native advanced APIs, and leaves application framing, stream I/O deadlines and protocol clients separate. No new cryptography, background runtime or service is introduced.


The optional control::firewall module validates unified endpoint drops; platform/linux/firewall owns the libnftables FFI context, strict owner-table creation, namespace identity and atomic replacements. The native socket lifetime owns transient rules. Windows has a WFP dynamic-session ALE authorization adapter (compile/link verified, native proof pending); macOS returns Unsupported. socketProtocol lives in system, with its existing system::sockets re-export preserved. Default features gain no native dependency.

The tls feature also exports acceptTls for bounded server handshakes on caller-accepted Tokio TCP streams. Caller ServerConfig owns certificates, ALPN and client verification; no server runtime or authentication policy is installed by unifinet.

Counter comparison stays in system::counters as shared pure arithmetic. Native adapters still return raw cumulative snapshots. compareInterfaceCounters requires caller-confirmed epoch continuity and exposes exact deltas, missing/decreased states and query-timed rate estimates; it supplies no sampler, epoch detector or interface lifecycle tracker.

Windows firewall keeps its engine handle and filter IDs private and thread-bound. WFP native transactions replace only owned IDs. Typed FWP selectors preserve host-order IPv4/port values and IPv6 octets. Thread impersonation is rejected; callers still own broker authorization and elevation UX. Dynamic object lifetime is BFE-managed, not a persistence guarantee.

The macOS processInfo adapter uses public BSD start metadata bracketed around kqueue exit registration. A private owned descriptor and mutex-latched exit state retain the monitor; isRunning never reopens the PID. Native metadata units remain explicit, and socket ownership is not inferred. Production/native test source compiles; Mac execution remains a proof gate.

Per-descriptor macOS socket inspection is separate from global socket-table enumeration. platform/macos/socket mirrors public fixed-width proc_info.h data layout and uses libc proc_pidfdinfo, with exact returned-size checks and typed IP/TCP translation. Only selected shared fields leave the adapter; opaque native handles stay private. Embedded IPv6 scope mode is checked rather than assumed. tests/macos.c is the real-SDK ABI gate, which cannot run on this Linux host.

Linux getProcessSocket reuses the anchored procfs descriptor directory and existing bounded INET_DIAG tables. nativeDescriptorInodeMatch is explicit association evidence, distinct from a direct native descriptor query or retained lifetime proof. A complete unique table match and unchanged final descriptor inode are required; no namespace entry or fd duplication occurs.

macOS neighborInfo uses passive RTF_LLINFO routing sysctl records with checked native headers and four-byte sockaddr padding. Shared macOS routing and IPv6 scope helpers are reused by interface counters and socket inspection. Native neighbor state is optional across providers: Linux/Windows retain Some(code), Mac routing-cache rows return None and unknown normalized state. The public Rust field-type correction requires rebuilding callers; no storage migration occurs.

Mac routeInfo reads NET_RT_DUMP with the shared checked routing buffer/sockaddr walker. Host and contiguous compact masks become typed prefixes, IP gateways/scopes and interfaces remain native, and unsupported masks fail explicitly. A common IPv6 scope decoder now serves route, neighbor and socket adapters. Policy/metrics/next-hop groups are not fabricated; omitted sockaddr slots retain provider-specific RTAX IDs.


Optional raw capture is `observe::capture`; private `platform::capture` delegates native handle and buffer ownership to the maintained pcap binding. The public session exposes borrowed packet views and native statistics, with explicit device/filter selection and validated bounds. It carries no process attribution, storage or authorization policy. Native permissions and provider prompts remain platform responsibilities; broker authorization must precede opening.

SDK boundaries and feature migration are described in [features](features.md). Consumers own service executables, installation/update/uninstall, approval UX and application-specific grant/deployment policy. These are guidance topics, not mandatory SDK runtime behavior.
