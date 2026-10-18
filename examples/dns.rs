#![allow(non_snake_case)]
use std::{error::Error, net::SocketAddr, time::Duration};
use unifinet::protocols::dns::{
    self,
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    proto::rr::{Name, RecordType},
};
fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [server, name, recordType] = arguments.as_slice() else {
        return Err("Supply a numeric DNS server IP:port, absolute name, and record type; no default server is contacted".into());
    };
    let server: SocketAddr = server.parse()?;
    let name = Name::from_ascii(name)?;
    let recordType: RecordType = recordType.parse()?;
    let mut udp = ConnectionConfig::udp();
    udp.port = server.port();
    let mut tcp = ConnectionConfig::tcp();
    tcp.port = server.port();
    let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
        server.ip(),
        true,
        vec![udp, tcp],
    )]);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let resolver = dns::createResolver(config, Duration::from_secs(5))?;
        let result = dns::queryRecords(&resolver, name, recordType, Duration::from_secs(5)).await?;
        println!("Received {} answer records", result.answers().len());
        Ok(())
    })
}
