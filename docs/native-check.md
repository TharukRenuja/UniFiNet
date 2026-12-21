# Native diagnostic tool

The `native-check` example runs **read-only local inspection** as an ordinary user. It reports OS and architecture, provider result counts, and native error codes. Its designated output omits interface names, addresses, DNS values, process names, paths, and socket endpoints.

## Build and run

Build on the target OS with the native Rust linker and SDK. On macOS, install Xcode Command Line Tools.

```sh
cargo build --locked --release --example native-check --features nativeCheck
./target/release/examples/native-check
```

On Windows, run `target\release\examples\native-check.exe` from the checkout. The manual **Build macOS diagnostic** workflow can also build an unsigned Apple Silicon executable. Follow your organization's executable trust policy when running artifacts.

## Read the result

The tool checks address and link inventory, route snapshots, configured DNS, process inventory, and its own process lifetime and descriptor visibility. **A nonzero exit means a selected check failed.** Individual results remain visible. Use [native validation](native.md) to check other workflows, including traffic collection and authorized control.
