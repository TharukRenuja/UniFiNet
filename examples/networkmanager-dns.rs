#![allow(non_snake_case)]

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let snapshot = unifinet::system::dns::getNetworkManagerDnsConfiguration()?;
    let serverCount = snapshot
        .entries
        .iter()
        .map(|entry| entry.servers.len())
        .sum::<usize>();
    let vpnEntries = snapshot
        .entries
        .iter()
        .filter(|entry| entry.vpn == Some(true))
        .count();
    let active = unifinet::system::dns::getNetworkManagerActiveDnsConfigurations(16)?;
    let dnsFamilies = active
        .connections
        .iter()
        .map(|connection| {
            usize::from(connection.ipv4.is_some()) + usize::from(connection.ipv6.is_some())
        })
        .sum::<usize>();
    let domainCount = active
        .connections
        .iter()
        .flat_map(|connection| [connection.ipv4.as_ref(), connection.ipv6.as_ref()])
        .flatten()
        .map(|configuration| configuration.domains.len() + configuration.searches.len())
        .sum::<usize>();
    let defaultIpv4Connections = active
        .connections
        .iter()
        .filter(|connection| connection.defaultIpv4)
        .count();
    let defaultIpv6Connections = active
        .connections
        .iter()
        .filter(|connection| connection.defaultIpv6)
        .count();
    println!(
        "provider=networkManagerDns mode={} rcManager={} entries={} servers={} vpnEntries={} activeConnections={} dnsFamilies={} domainRecords={} defaultIpv4Connections={} defaultIpv6Connections={} truncated={}",
        snapshot.mode,
        snapshot.rcManager,
        snapshot.entries.len(),
        serverCount,
        vpnEntries,
        active.connections.len(),
        dnsFamilies,
        domainCount,
        defaultIpv4Connections,
        defaultIpv6Connections,
        active.truncated
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This read-only NetworkManager DNS example requires Linux.");
    std::process::exit(2);
}
