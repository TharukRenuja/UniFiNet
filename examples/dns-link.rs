#![allow(non_snake_case)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [index] = arguments.as_slice() else {
        return Err("Supply one positive interface index".into());
    };
    let snapshot = unifinet::system::dns::getDnsLinkConfiguration(index.parse()?)?;
    println!(
        "interface={} provider={} defaultRoute={} servers={} domains={}",
        snapshot.interfaceIndex,
        snapshot.configuration.provider,
        snapshot.defaultRoute,
        snapshot.configuration.servers.len(),
        snapshot.configuration.domains.len(),
    );
    println!(
        "dnsOverTls={:?} dnssec={:?} dnssecSupported={:?} nativeScopesMask={:?}",
        snapshot.dnsOverTls, snapshot.dnssec, snapshot.dnssecSupported, snapshot.nativeScopesMask
    );
    Ok(())
}
