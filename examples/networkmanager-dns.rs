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
    if snapshot.mode == "default" {
        let plan = unifinet::system::dns::planNetworkManagerDefaultDnsEntries(&snapshot)?;
        println!(
            "defaultPriorityPlan eligibleEntries={} excludedEntries={} negativePriorityExclusion={}",
            plan.orderedEntryIndices.len(),
            plan.excludedEntryIndices.len(),
            plan.negativePriorityExclusion
        );
    }
    if let Some(queryName) = std::env::args().nth(1) {
        let plan =
            unifinet::system::dns::planNetworkManagerDnsCandidates(&snapshot, &active, &queryName)?;
        let domainCandidates = plan
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.source
                    != unifinet::system::dns::networkManagerDnsCandidateSource::defaultRoute
            })
            .count();
        let fallbackCandidates = plan.candidates.len() - domainCandidates;
        println!(
            "queryPlan splitDnsSupport={:?} candidates={} domainCandidates={} defaultRouteFallbacks={} snapshotTruncated={}",
            plan.splitDnsSupport,
            plan.candidates.len(),
            domainCandidates,
            fallbackCandidates,
            plan.snapshotTruncated
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This read-only NetworkManager DNS example requires Linux.");
    std::process::exit(2);
}
