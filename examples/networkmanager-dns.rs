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
    println!(
        "provider=networkManagerDns mode={} rcManager={} entries={} servers={} vpnEntries={}",
        snapshot.mode,
        snapshot.rcManager,
        snapshot.entries.len(),
        serverCount,
        vpnEntries
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This read-only NetworkManager DNS example requires Linux.");
    std::process::exit(2);
}
