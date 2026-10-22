//! Exclusive native runtime address creation, using the checked private ACK transport.
#![allow(non_snake_case)]
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    address::{AddressAttribute, AddressMessage, AddressScope},
};
use std::{io, net::IpAddr, time::Instant};
fn message(index: u32, address: IpAddr, prefix: u8) -> AddressMessage {
    let mut row = AddressMessage::default();
    row.header.index = index;
    row.header.prefix_len = prefix;
    row.header.family = if address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    row.header.scope = if address.is_loopback() {
        AddressScope::Host
    } else if matches!(address,IpAddr::V4(value) if value.is_link_local())
        || matches!(address,IpAddr::V6(value) if value.is_unicast_link_local())
    {
        AddressScope::Link
    } else {
        AddressScope::Universe
    };
    row.attributes.push(AddressAttribute::Address(address));
    if address.is_ipv4() {
        row.attributes.push(AddressAttribute::Local(address));
    }
    row
}
pub(crate) fn addAddress(
    deadline: Instant,
    index: u32,
    address: IpAddr,
    prefix: u8,
) -> io::Result<()> {
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::NewAddress(message(index, address, prefix)),
        NLM_F_CREATE | NLM_F_EXCL,
    )
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn nativeAddressPreservesHostAndLocalSemantics() {
        for text in [
            "192.0.2.17",
            "2001:db8::17",
            "fe80::17",
            "127.0.0.17",
            "169.254.1.17",
        ] {
            let address: IpAddr = text.parse().unwrap();
            let row = message(19, address, 24);
            assert_eq!(row.header.index, 19);
            assert_eq!(row.header.prefix_len, 24);
            assert!(row.attributes.contains(&AddressAttribute::Address(address)));
            assert_eq!(
                row.attributes.contains(&AddressAttribute::Local(address)),
                address.is_ipv4()
            );
            assert!(row.header.flags.is_empty());
            assert_eq!(row.attributes.len(), if address.is_ipv4() { 2 } else { 1 });
        }
        assert_eq!(
            message(1, "fe80::1".parse().unwrap(), 64).header.scope,
            AddressScope::Link
        );
        assert_eq!(
            message(1, "127.0.0.1".parse().unwrap(), 8).header.scope,
            AddressScope::Host
        );
    }
}
