#[cfg(target_os = "macos")]
use std::process::Command;
use std::{io, process::ExitCode, time::Duration};
use unifinet::system::{addressFamily, processes, routes, sockets};

#[allow(non_snake_case)]
fn reportCheck(name: &str, result: io::Result<String>) -> bool {
    match result {
        Ok(details) => {
            println!("check={name} status=passed {details}");
            true
        }
        Err(error) => {
            println!(
                "check={name} status=failed errorKind={:?} nativeCode={}",
                error.kind(),
                error
                    .raw_os_error()
                    .map_or_else(|| "none".to_owned(), |code| code.to_string())
            );
            false
        }
    }
}

#[allow(non_snake_case)]
fn hostVersion() -> String {
    #[cfg(target_os = "macos")]
    {
        return Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
            .filter(|version| !version.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
    }
    #[cfg(not(target_os = "macos"))]
    {
        "notMacOS".to_owned()
    }
}

fn main() -> ExitCode {
    println!(
        "unifinetNativeCheck version={} os={} arch={} hostVersion={}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        hostVersion()
    );

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut record = |name: &str, result| {
        if reportCheck(name, result) {
            passed += 1;
        } else {
            failed += 1;
        }
    };

    record(
        "interfaceAddresses",
        unifinet::system::interfaces::listInterfaceAddresses()
            .map(|rows| format!("records={}", rows.len())),
    );
    record(
        "interfaceLinks",
        unifinet::system::inventory::listInterfaceLinks()
            .map(|rows| format!("records={}", rows.len())),
    );
    for family in [addressFamily::ipv4, addressFamily::ipv6] {
        let name = match family {
            addressFamily::ipv4 => "routesIpv4",
            addressFamily::ipv6 => "routesIpv6",
        };
        record(
            name,
            routes::listRoutes(family, Duration::from_secs(3), 4096).map(|snapshot| {
                format!(
                    "records={} truncated={}",
                    snapshot.records.len(),
                    snapshot.truncated
                )
            }),
        );
    }
    record(
        "dnsConfiguration",
        unifinet::system::dns::getDnsConfiguration().map(|snapshot| {
            format!(
                "provider={} servers={} fallbackServers={} domains={}",
                snapshot.provider,
                snapshot.servers.len(),
                snapshot.fallbackServers.as_ref().map_or(0, Vec::len),
                snapshot.domains.len()
            )
        }),
    );
    record(
        "processInventory",
        processes::listProcesses(Duration::from_secs(3), 4096).map(|snapshot| {
            format!(
                "records={} truncated={}",
                snapshot.processIds.len(),
                snapshot.truncated
            )
        }),
    );
    record(
        "selfProcessLifetime",
        processes::openProcess(std::process::id()).and_then(|process| {
            process.isRunning().and_then(|running| {
                if running {
                    Ok("running=true".to_owned())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "The diagnostic process was not visible to its native provider",
                    ))
                }
            })
        }),
    );
    record(
        "selfSocketDescriptors",
        sockets::listSocketDescriptors(std::process::id(), Duration::from_secs(3), 1024).map(
            |snapshot| {
                format!(
                    "records={} truncated={}",
                    snapshot.records.len(),
                    snapshot.truncated
                )
            },
        ),
    );

    println!("summary passed={passed} failed={failed}");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
