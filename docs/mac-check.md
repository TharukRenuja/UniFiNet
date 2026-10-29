# Run the Unifinet check on an M3 Mac

This guide is for the friend testing the Apple Silicon diagnostic. They do not need the Unifinet source, Rust, Xcode, administrator access, or access to the GitHub repository.

## Before sending it

1. Download the artifact **unifinet-native-check-macos-arm64** from [GitHub Actions run 40883395020](https://github.com/TharukRenuja/UniFiNet/actions/runs/40883395020/artifacts/12902115482).
2. Extract the downloaded ZIP. It contains the executable `native-check`.
3. In that run's **Build diagnostic executable** job log, find the SHA-256 printed by **Record executable checksum**. Send the checksum to your friend along with the executable.

## Run it

1. Put `native-check` in a new folder, such as `UnifinetCheck` in Downloads.
2. Open Terminal. Type `cd ` (including the trailing space), drag the `UnifinetCheck` folder from Finder into Terminal, then press Return.
3. Run:

   ```sh
   shasum -a 256 ./native-check
   ```

   Confirm the result matches the checksum you sent. If it does not match, stop and tell you.
4. Run the check and save its report:

   ```sh
   chmod u+x ./native-check
   ./native-check > unifinet-report.txt 2>&1
   exitCode=$?
   cat unifinet-report.txt
   printf '\nExit code: %s\n' "$exitCode"
   ```

5. Send `unifinet-report.txt` and the displayed exit code back to you. If a check reports `failed`, send the full report anyway; that is useful evidence.

The expected final line on a fully successful run is `summary passed=8 failed=0`. The report includes OS version and architecture, check names, record counts, truncation flags and native error codes. It does not print interface names or addresses, DNS contents, process names or paths, or socket endpoints. It sends no network traffic, changes no settings and requests no administrator privileges.

## If macOS blocks it

This is an unsigned command-line binary. If macOS displays a security warning or the command is killed or blocked, stop and send you the exact message or a screenshot. Do not disable Gatekeeper, remove quarantine attributes, or run it with `sudo`. Apple documents how its security prompt works in [Safely open apps on your Mac](https://support.apple.com/en-ie/102445); this raw command-line tool may not offer the same approval flow as a signed app.

This smoke check covers local interface/address and link inventory, IPv4/IPv6 route snapshots, configured DNS, process inventory, the check process's lifetime handle and its own descriptor scan. It does not test global macOS socket attribution, traffic monitoring, firewall enforcement, VPN behavior, or signed system extensions.
