//! Read-only provider inventory; print counts rather than local identifiers.
#![allow(non_snake_case)]
#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    let snapshot = unifinet::system::vpn::listNetworkManagerVpnConnections(
        std::time::Duration::from_secs(3),
        128,
    )?;
    let pluginCount = snapshot
        .connections
        .iter()
        .filter(|connection| connection.nativeVpnFlag)
        .count();
    let wireguardCount = snapshot
        .connections
        .iter()
        .filter(|connection| connection.nativeConnectionType == "wireguard")
        .count();
    println!(
        "NetworkManager records={} pluginRecords={pluginCount} wireguardRecords={wireguardCount} truncated={}",
        snapshot.connections.len(),
        snapshot.truncated
    );
    Ok(())
}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    let snapshot =
        unifinet::system::vpn::listWindowsRasConnections(std::time::Duration::from_secs(5), 128)?;
    println!(
        "RAS records={} truncated={}",
        snapshot.connections.len(),
        snapshot.truncated
    );
    Ok(())
}
#[cfg(target_os = "macos")]
fn main() -> std::io::Result<()> {
    let snapshot =
        unifinet::system::vpn::listMacosConnectionServices(std::time::Duration::from_secs(5), 128)?;
    println!(
        "configured PPP/IPSec services={} truncated={}",
        snapshot.services.len(),
        snapshot.truncated
    );
    Ok(())
}
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "No VPN inventory provider implemented for this example on this OS",
    ))
}
