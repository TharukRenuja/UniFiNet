# Third-party notices

Thanks to the maintainers and contributors of the libraries, native interfaces, and tools that Unifinet builds on. Dependencies retain their own license terms. The [Unifinet license](LICENSE) covers project-owned material within its stated scope.

## Rust dependencies

The table credits every direct dependency and development dependency in [Cargo.toml](Cargo.toml). [Cargo.lock](Cargo.lock) records the complete resolved package inventory, including transitive dependencies such as [AWS-LC](https://github.com/aws/aws-lc).

### Platform and networking crates

| Project | Crates |
| --- | --- |
| [Rust standard bindings](https://github.com/rust-lang/libc), [if-addrs](https://github.com/messense/if-addrs), and [getifs](https://github.com/al8n/getifs) | `libc`, `if-addrs`, `getifs` |
| [Rust Netlink](https://github.com/rust-netlink) and [libbpf-rs](https://github.com/libbpf/libbpf-rs) | `netlink-sys`, `netlink-packet-core`, `netlink-packet-route`, `netlink-packet-sock-diag`, `libbpf-rs` |
| [gtk-rs](https://gtk-rs.org/) and [zbus](https://github.com/dbus2/zbus) | `gio`, `zbus` |
| [windows-rs](https://github.com/microsoft/windows-rs) | `windows-sys` |
| [objc2](https://github.com/madsmtm/objc2) | `objc2`, `objc2-core-location`, `objc2-core-wlan`, `objc2-foundation`, `objc2-network-extension`, `objc2-system-extensions`, `block2`, `dispatch2` |
| [core-foundation-rs](https://github.com/servo/core-foundation-rs), [security-framework-rs](https://github.com/kornelski/rust-security-framework), and [system-configuration-rs](https://github.com/mullvad/system-configuration-rs) | `core-foundation`, `security-framework-sys`, `system-configuration` |
| [rust-pcap](https://github.com/rust-pcap/pcap) and [etherparse](https://github.com/JulianSchmid/etherparse) | `pcap`, `etherparse` |

### Async runtime and protocol crates

| Project | Crates |
| --- | --- |
| [Tokio](https://tokio.rs/), [Futures](https://github.com/rust-lang/futures-rs), [async-io](https://github.com/smol-rs/async-io), and [Bytes](https://github.com/tokio-rs/bytes) | `tokio`, `tokio-util`, `futures-util`, `async-io`, `bytes` |
| [Rustls](https://github.com/rustls/rustls), [tokio-rustls](https://github.com/rustls/tokio-rustls), and [rustls-platform-verifier](https://github.com/rustls/rustls-platform-verifier) | `rustls`, `tokio-rustls`, `rustls-platform-verifier` |
| [RustCrypto](https://github.com/RustCrypto), [Rand](https://github.com/rust-random/rand), and [Serde](https://serde.rs/) | `aes-gcm`, `zeroize`, `rand`, `serde_json` |
| [Quinn](https://github.com/quinn-rs/quinn), [Reqwest](https://github.com/seanmonstar/reqwest), and [Hyperium](https://github.com/hyperium) | `quinn`, `reqwest`, `h3`, `h3-quinn`, `h2`, `http` |
| [Tungstenite](https://github.com/snapview/tungstenite-rs) and [rust-url](https://github.com/servo/rust-url) | `tungstenite`, `tokio-tungstenite`, `url` |
| [Hickory DNS](https://github.com/hickory-dns/hickory-dns) and [surge-ping](https://github.com/kolapapa/surge-ping) | `hickory-resolver`, `surge-ping` |
| [Russh](https://github.com/Eugeny/russh), [russh-sftp](https://github.com/AspectUnk/russh-sftp), and [SuppaFTP](https://github.com/veeso/suppaftp) | `russh`, `russh-sftp`, `suppaftp` |
| [Lettre](https://github.com/lettre/lettre), [async-imap](https://github.com/async-email/async-imap), and [rumqtt](https://github.com/bytebeamio/rumqtt) | `lettre`, `async-imap`, `rumqttc` |

## Native components and tools

| Project | Role |
| --- | --- |
| [Linux kernel](https://www.kernel.org/), [libbpf](https://github.com/libbpf/libbpf), and [libbpf-sys](https://github.com/libbpf/libbpf-sys) | Linux BPF interfaces, headers, loader library, and Rust FFI |
| [Netfilter and nftables](https://netfilter.org/projects/nftables/) | System `libnftables` library for the optional Linux firewall backend |
| [NetworkManager](https://networkmanager.dev/), [systemd](https://systemd.io/), [GIO](https://docs.gtk.org/gio/), [polkit](https://www.freedesktop.org/software/polkit/docs/latest/), and [Secret Service](https://specifications.freedesktop.org/secret-service-spec/latest/) | Linux service and desktop integrations for network, DNS, proxy, authorization, and credential operations |
| [libpcap](https://www.tcpdump.org/) and [Npcap](https://npcap.com/) | Externally supplied capture runtimes |
| [Wintun](https://www.wintun.net/) and [WinDivert](https://reqrypt.org/windivert.html) | Externally supplied Windows tunnel and packet-control drivers |
| [Windows SDK](https://developer.microsoft.com/windows/downloads/windows-sdk/) and [Apple SDKs](https://developer.apple.com/xcode/) | OS APIs and native development tools |
| [Clang](https://clang.llvm.org/), [Rust and Cargo](https://www.rust-lang.org/), and [Python](https://www.python.org/) | Native builds, SDK builds, and developer test tooling |

## Redistribution

**Use the notices for the exact build you ship.** Optional features select different dependency trees. A binary or installer that includes native libraries, capture runtimes, or drivers must account for the license terms and notices of those components. Consult the upstream license files and the resolved dependencies for that build.
