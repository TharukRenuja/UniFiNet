# Native diagnostic tool

`native-check` is a read-only, single-process smoke check for local network inspection APIs. It reports OS/architecture, macOS version, result counts and native error codes. It does not print interface names, addresses, DNS values, process names, paths or socket endpoints. It makes no network connections, requests no elevated privileges, changes no settings and installs no service or extension.

Build on the Mac that will run it, with Rust and Xcode Command Line Tools installed:

```sh
cargo build --locked --release --example native-check --features nativeCheck
./target/release/examples/native-check > unifinet-report.txt
```

After this change is pushed, the repository owner can also run the manual `Build macOS diagnostic` GitHub Actions workflow. It uploads a single Apple Silicon executable artifact; the friend only needs the downloaded executable, not the repository or source. The artifact is unsigned, so macOS may require the user to approve opening it.

Send back `unifinet-report.txt` and the Mac's model/OS build. The report contains counts only. A nonzero exit means at least one selected API returned a native error; each check still runs and records its own result.

The tool checks address/link inventory, IPv4/IPv6 route snapshots, configured DNS, visible process inventory, the diagnostic process's lifetime handle and its own descriptor scan. These are smoke checks, not proof of global socket attribution, traffic accounting, firewall enforcement, VPN behavior, signed extension callbacks or crash cleanup. macOS's SDK has no global socket-table API in this adapter, so no global-table check is claimed.

Build on the M3 itself to get a native `aarch64-apple-darwin` executable. The Linux development host cannot link a macOS executable without Apple's SDK. The executable is unsigned in this workflow; share it only through a channel your friend trusts. Signing/notarization is outside this test tool and does not change the library's source-distribution policy.
