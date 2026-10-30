#![allow(non_snake_case)]

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let configuration = unifinet::system::dns::readResolvConfConfiguration()?;
    println!(
        "provider={} nameservers={} searchDomains={}",
        configuration.provider,
        configuration.servers.len(),
        configuration.domains.len()
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This read-only resolver-file example requires Linux.");
    std::process::exit(2);
}
