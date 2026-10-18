//! systemd-resolved provider snapshot. No activation, resolution or setting changes.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::dns::{dnsConfiguration, dnsDomain, dnsDomainRole, dnsServer};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use zbus::{
    blocking::{connection::Builder, fdo::DBusProxy},
    names::BusName,
    zvariant::OwnedValue,
};

type nativeDnsServer = (i32, i32, Vec<u8>, u16, String);
type nativeDnsDomain = (i32, String, bool);

fn interfaceIndex(index: i32) -> io::Result<Option<u32>> {
    match index {
        0 => Ok(None),
        1.. => Ok(Some(index as u32)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Negative DNS interface index",
        )),
    }
}
fn validName(name: &str, emptyAllowed: bool) -> io::Result<()> {
    if name.len() > 255 || name.contains('\0') || (!emptyAllowed && name.is_empty()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid configured DNS name",
        ));
    }
    Ok(())
}
fn decodeServers(servers: Vec<nativeDnsServer>) -> io::Result<Vec<dnsServer>> {
    if servers.len() > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS server count exceeds limit",
        ));
    }
    servers
        .into_iter()
        .map(|(index, family, bytes, port, serverName)| {
            let address = match (family, bytes.len()) {
                (2, 4) => IpAddr::V4(Ipv4Addr::from(
                    <[u8; 4]>::try_from(bytes.as_slice()).unwrap(),
                )),
                (10, 16) => IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(bytes.as_slice()).unwrap(),
                )),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid configured DNS address family/length",
                    ));
                }
            };
            validName(&serverName, true)?;
            Ok(dnsServer {
                providerScope: None,
                interfaceIndex: interfaceIndex(index)?,
                address,
                scopeId: None,
                port: Some(port),
                tlsServerName: if serverName.is_empty() {
                    None
                } else {
                    Some(serverName)
                },
            })
        })
        .collect()
}
fn takeProperty(values: &mut HashMap<String, OwnedValue>, name: &str) -> io::Result<OwnedValue> {
    values.remove(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("DNS provider does not expose {name}"),
        )
    })
}
fn decodeSnapshot(mut values: HashMap<String, OwnedValue>) -> io::Result<dnsConfiguration> {
    let servers: Vec<nativeDnsServer> = takeProperty(&mut values, "DNSEx")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let fallback: Vec<nativeDnsServer> = takeProperty(&mut values, "FallbackDNSEx")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let domains: Vec<nativeDnsDomain> = takeProperty(&mut values, "Domains")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if domains.len() > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS domain count exceeds limit",
        ));
    }
    let domains = domains
        .into_iter()
        .map(|(index, name, routeOnly)| {
            validName(&name, false)?;
            Ok(dnsDomain {
                providerScope: None,
                interfaceIndex: interfaceIndex(index)?,
                name,
                role: if routeOnly {
                    dnsDomainRole::routing
                } else {
                    dnsDomainRole::search
                },
                routeOnly: Some(routeOnly),
            })
        })
        .collect::<io::Result<_>>()?;
    Ok(dnsConfiguration {
        provider: "systemdResolved",
        servers: decodeServers(servers)?,
        fallbackServers: Some(decodeServers(fallback)?),
        domains,
    })
}

pub(crate) fn getDnsConfiguration() -> io::Result<dnsConfiguration> {
    let connection = Builder::system()
        .map_err(io::Error::other)?
        .method_timeout(Duration::from_secs(3))
        .build()
        .map_err(io::Error::other)?;
    let bus = DBusProxy::new(&connection).map_err(io::Error::other)?;
    // Pin the existing owner: do not activate a service or switch peers during the snapshot.
    let name = BusName::try_from("org.freedesktop.resolve1").map_err(io::Error::other)?;
    let owner = bus.get_name_owner(name).map_err(io::Error::other)?;
    let message = connection
        .call_method(
            Some(owner),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &("org.freedesktop.resolve1.Manager",),
        )
        .map_err(io::Error::other)?;
    let values: HashMap<String, OwnedValue> =
        message.body().deserialize().map_err(io::Error::other)?;
    decodeSnapshot(values)
}

#[cfg(test)]
mod checks {
    use super::*;
    use zbus::zvariant::Value;
    fn property<T: Into<Value<'static>>>(value: T) -> OwnedValue {
        value.into().try_into().unwrap()
    }
    #[test]
    fn scopedServersAndRoutingDomains() {
        let values = HashMap::from([
            (
                "DNSEx".into(),
                property(vec![
                    (0i32, 2i32, vec![192u8, 0, 2, 53], 0u16, String::new()),
                    (
                        7,
                        10,
                        "fe80::53".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                        853,
                        "resolver.example".into(),
                    ),
                ]),
            ),
            (
                "FallbackDNSEx".into(),
                property(Vec::<nativeDnsServer>::new()),
            ),
            (
                "Domains".into(),
                property(vec![
                    (7i32, "corp.example".to_owned(), true),
                    (0, "example".into(), false),
                ]),
            ),
        ]);
        let snapshot = decodeSnapshot(values).unwrap();
        assert_eq!(snapshot.servers[0].interfaceIndex, None);
        assert_eq!(snapshot.servers[0].port, Some(0));
        assert_eq!(snapshot.servers[1].interfaceIndex, Some(7));
        assert_eq!(
            snapshot.servers[1].tlsServerName.as_deref(),
            Some("resolver.example")
        );
        assert_eq!(snapshot.fallbackServers, Some(vec![]));
        assert_eq!(snapshot.domains[0].routeOnly, Some(true));
        assert_eq!(snapshot.domains[1].routeOnly, Some(false));
    }
    #[test]
    fn malformedProviderDataIsAnError() {
        assert_eq!(
            decodeSnapshot(HashMap::new()).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        for (index, family, bytes) in [
            (-1, 2, vec![127, 0, 0, 1]),
            (1, 10, vec![127, 0, 0, 1]),
            (1, 99, vec![0; 16]),
        ] {
            assert_eq!(
                decodeServers(vec![(index, family, bytes, 53, String::new())])
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(decodeServers(vec![(1, 2, vec![127, 0, 0, 1], 53, "bad\0name".into())]).is_err());
        let values = HashMap::from([("DNSEx".into(), property("wrong type"))]);
        assert_eq!(
            decodeSnapshot(values).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
