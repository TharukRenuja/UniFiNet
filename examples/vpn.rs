//! Read-only provider inventory; print counts rather than local identifiers.
#![allow(non_snake_case)]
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
    println!("NetworkManager records={} pluginRecords={pluginCount} wireguardRecords={wireguardCount} truncated={}",snapshot.connections.len(),snapshot.truncated);
    Ok(())
}
