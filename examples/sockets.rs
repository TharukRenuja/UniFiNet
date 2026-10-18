#![allow(non_snake_case)]
use std::time::Duration;
use unifinet::system::sockets::{addressFamily, listSockets, socketProtocol};
fn main() -> std::io::Result<()> {
    for family in [addressFamily::ipv4, addressFamily::ipv6] {
        for protocol in [socketProtocol::tcp, socketProtocol::udp] {
            let snapshot = listSockets(family, protocol, Duration::from_secs(3), 4096)?;
            println!(
                "{family:?} {protocol:?}: {} rows, truncated={}",
                snapshot.records.len(),
                snapshot.truncated
            );
        }
    }
    Ok(())
}
