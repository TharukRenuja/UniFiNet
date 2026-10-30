//! systemd-resolved provider snapshot. No activation, resolution or setting changes.
#![allow(non_snake_case, non_camel_case_types)]
use crate::system::dns::{dnsConfiguration, dnsDomain, dnsDomainRole, dnsServer};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read},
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

#[allow(non_upper_case_globals)]
const resolvConfMaxBytes: usize = 65536;
#[allow(non_upper_case_globals)]
const resolvConfMaxServers: usize = 64;
#[allow(non_upper_case_globals)]
const resolvConfMaxDomains: usize = 256;

fn decodeResolvConf(contents: &str) -> io::Result<dnsConfiguration> {
    if contents.len() > resolvConfMaxBytes || contents.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Resolver file exceeds limits or contains NUL",
        ));
    }
    let mut servers = Vec::new();
    let mut searchDomains = None;
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        let Some(directive) = fields.next() else {
            continue;
        };
        match directive {
            "nameserver" => {
                let address = fields.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Missing DNS nameserver address")
                })?;
                if fields.next().is_some() || servers.len() == resolvConfMaxServers {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid or excessive DNS nameserver entry",
                    ));
                }
                let address = address.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid DNS nameserver address")
                })?;
                servers.push(dnsServer {
                    providerScope: None,
                    interfaceIndex: None,
                    address,
                    scopeId: None,
                    port: None,
                    tlsServerName: None,
                });
            }
            "search" | "domain" => {
                let names = fields.collect::<Vec<_>>();
                if (directive == "domain" && names.len() != 1) || names.len() > resolvConfMaxDomains
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid or excessive DNS search-domain list",
                    ));
                }
                for name in &names {
                    crate::system::dns::validateDnsName(name).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "Invalid DNS search domain")
                    })?;
                }
                searchDomains = Some(names);
            }
            _ => {}
        }
    }
    let domains = searchDomains
        .unwrap_or_default()
        .into_iter()
        .map(|name| dnsDomain {
            providerScope: None,
            interfaceIndex: None,
            name: name.to_owned(),
            role: dnsDomainRole::search,
            routeOnly: None,
        })
        .collect();
    Ok(dnsConfiguration {
        provider: "linuxResolvConf",
        servers,
        fallbackServers: None,
        domains,
    })
}

pub(crate) fn readResolvConfConfiguration() -> io::Result<dnsConfiguration> {
    let file = File::open("/etc/resolv.conf")?;
    let mut contents = Vec::with_capacity(4096);
    file.take((resolvConfMaxBytes + 1) as u64)
        .read_to_end(&mut contents)?;
    if contents.len() > resolvConfMaxBytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Resolver file exceeds the size limit",
        ));
    }
    let contents = std::str::from_utf8(&contents)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Resolver file is not UTF-8"))?;
    decodeResolvConf(contents)
}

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

#[allow(non_upper_case_globals)]
const networkManagerMaxEntries: usize = 256;
#[allow(non_upper_case_globals)]
const networkManagerMaxServers: usize = 16384;

fn takeNetworkManagerProperty(
    values: &mut HashMap<String, OwnedValue>,
    name: &str,
) -> io::Result<OwnedValue> {
    values.remove(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("NetworkManager DNS entry does not expose {name}"),
        )
    })
}

fn decodeNetworkManagerEntry(
    mut values: HashMap<String, OwnedValue>,
) -> io::Result<crate::system::dns::networkManagerDnsEntry> {
    use crate::system::dns::networkManagerDnsEntry;
    let nameservers: Vec<String> = takeNetworkManagerProperty(&mut values, "nameservers")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let priority: i32 = takeNetworkManagerProperty(&mut values, "priority")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let interface = values
        .remove("interface")
        .map(String::try_from)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let vpn = values
        .remove("vpn")
        .map(bool::try_from)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if interface
        .as_deref()
        .is_some_and(|name| name.is_empty() || name.len() > 255 || name.contains('\0'))
        || nameservers.len() > networkManagerMaxServers
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid or excessive NetworkManager DNS entry",
        ));
    }
    let servers = nameservers
        .into_iter()
        .map(|address| {
            address.parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid NetworkManager DNS server address",
                )
            })
        })
        .collect::<io::Result<Vec<IpAddr>>>()?;
    Ok(networkManagerDnsEntry {
        priority,
        interface,
        vpn,
        servers,
    })
}

fn decodeNetworkManagerSnapshot(
    mode: String,
    rcManager: String,
    entries: Vec<HashMap<String, OwnedValue>>,
) -> io::Result<crate::system::dns::networkManagerDnsConfiguration> {
    use crate::system::dns::networkManagerDnsConfiguration;
    if mode.len() > 255
        || rcManager.len() > 255
        || mode.contains('\0')
        || rcManager.contains('\0')
        || entries.len() > networkManagerMaxEntries
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid or excessive NetworkManager DNS snapshot",
        ));
    }
    let entries = entries
        .into_iter()
        .map(decodeNetworkManagerEntry)
        .collect::<io::Result<Vec<_>>>()?;
    if entries
        .iter()
        .map(|entry| entry.servers.len())
        .sum::<usize>()
        > networkManagerMaxServers
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NetworkManager DNS server count exceeds limit",
        ));
    }
    Ok(networkManagerDnsConfiguration {
        mode,
        rcManager,
        entries,
    })
}

pub(crate) fn getNetworkManagerDnsConfiguration()
-> io::Result<crate::system::dns::networkManagerDnsConfiguration> {
    let connection = Builder::system()
        .map_err(io::Error::other)?
        .method_timeout(Duration::from_secs(3))
        .build()
        .map_err(io::Error::other)?;
    let bus = DBusProxy::new(&connection).map_err(io::Error::other)?;
    let owner = bus
        .get_name_owner(
            BusName::try_from("org.freedesktop.NetworkManager").map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
    let message = connection
        .call_method(
            Some(owner),
            "/org/freedesktop/NetworkManager/DnsManager",
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &("org.freedesktop.NetworkManager.DnsManager",),
        )
        .map_err(io::Error::other)?;
    let mut values: HashMap<String, OwnedValue> =
        message.body().deserialize().map_err(io::Error::other)?;
    let mode: String = takeNetworkManagerProperty(&mut values, "Mode")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let rcManager: String = takeNetworkManagerProperty(&mut values, "RcManager")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let entries: Vec<HashMap<String, OwnedValue>> =
        takeNetworkManagerProperty(&mut values, "Configuration")?
            .try_into()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    decodeNetworkManagerSnapshot(mode, rcManager, entries)
}

#[allow(non_upper_case_globals)]
const networkManagerMaxActiveConnections: usize = 4096;
#[allow(non_upper_case_globals)]
const networkManagerMaxDomains: usize = 256;
#[allow(non_upper_case_globals)]
const networkManagerMaxDevicesPerConnection: usize = 16;
#[allow(non_upper_case_globals)]
const networkManagerActivatedState: u32 = 2;

fn decodeNetworkManagerDnsFamily(
    mut values: HashMap<String, OwnedValue>,
) -> io::Result<crate::system::dns::networkManagerConnectionDnsFamily> {
    use crate::system::dns::networkManagerConnectionDnsFamily;
    let priority: i32 = takeNetworkManagerProperty(&mut values, "DnsPriority")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let domains: Vec<String> = takeNetworkManagerProperty(&mut values, "Domains")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let searches: Vec<String> = takeNetworkManagerProperty(&mut values, "Searches")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if domains.len() > networkManagerMaxDomains
        || searches.len() > networkManagerMaxDomains
        || domains
            .iter()
            .chain(&searches)
            .any(|name| name.len() > 255 || name.contains('\0'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid or excessive NetworkManager DNS domain data",
        ));
    }
    Ok(networkManagerConnectionDnsFamily {
        priority,
        domains,
        searches,
    })
}

fn objectPathValue(
    values: &mut HashMap<String, OwnedValue>,
    name: &str,
) -> io::Result<zbus::zvariant::OwnedObjectPath> {
    takeNetworkManagerProperty(values, name)?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn takeNetworkManagerDefaultRoutes(
    values: &mut HashMap<String, OwnedValue>,
) -> io::Result<(bool, bool)> {
    let defaultIpv4: bool = takeNetworkManagerProperty(values, "Default")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let defaultIpv6: bool = takeNetworkManagerProperty(values, "Default6")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok((defaultIpv4, defaultIpv6))
}

fn readNetworkManagerDnsFamily(
    connection: &zbus::blocking::Connection,
    owner: &zbus::names::UniqueName<'_>,
    path: &str,
    interface: &str,
) -> io::Result<Option<crate::system::dns::networkManagerConnectionDnsFamily>> {
    if path == "/" {
        return Ok(None);
    }
    let message = connection
        .call_method(
            Some(owner.clone()),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &(interface,),
        )
        .map_err(io::Error::other)?;
    let values: HashMap<String, OwnedValue> =
        message.body().deserialize().map_err(io::Error::other)?;
    decodeNetworkManagerDnsFamily(values).map(Some)
}

fn networkManagerActiveConnectionPaths(
    connection: &zbus::blocking::Connection,
    owner: &zbus::names::UniqueName<'_>,
) -> io::Result<Vec<zbus::zvariant::OwnedObjectPath>> {
    let message = connection
        .call_method(
            Some(owner.clone()),
            "/org/freedesktop/NetworkManager",
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &("org.freedesktop.NetworkManager",),
        )
        .map_err(io::Error::other)?;
    let mut values: HashMap<String, OwnedValue> =
        message.body().deserialize().map_err(io::Error::other)?;
    takeNetworkManagerProperty(&mut values, "ActiveConnections")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub(crate) fn getNetworkManagerActiveDnsConfigurations(
    maxConnections: usize,
) -> io::Result<crate::system::dns::networkManagerActiveDnsSnapshot> {
    use crate::system::dns::{networkManagerActiveDnsConnection, networkManagerActiveDnsSnapshot};
    let connection = Builder::system()
        .map_err(io::Error::other)?
        .method_timeout(Duration::from_millis(500))
        .build()
        .map_err(io::Error::other)?;
    let bus = DBusProxy::new(&connection).map_err(io::Error::other)?;
    let owner = bus
        .get_name_owner(
            BusName::try_from("org.freedesktop.NetworkManager").map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
    let activeConnections = networkManagerActiveConnectionPaths(&connection, &owner)?;
    if activeConnections.len() > networkManagerMaxActiveConnections {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NetworkManager active connection count exceeds limit",
        ));
    }
    let truncated = activeConnections.len() > maxConnections;
    let mut connections = Vec::with_capacity(activeConnections.len().min(maxConnections));
    let mut domainCount = 0usize;
    for path in activeConnections.iter().take(maxConnections) {
        let message = connection
            .call_method(
                Some(owner.clone()),
                path.as_str(),
                Some("org.freedesktop.DBus.Properties"),
                "GetAll",
                &("org.freedesktop.NetworkManager.Connection.Active",),
            )
            .map_err(io::Error::other)?;
        let mut values: HashMap<String, OwnedValue> =
            message.body().deserialize().map_err(io::Error::other)?;
        let state: u32 = takeNetworkManagerProperty(&mut values, "State")?
            .try_into()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let vpn: bool = takeNetworkManagerProperty(&mut values, "Vpn")?
            .try_into()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let (defaultIpv4, defaultIpv6) = takeNetworkManagerDefaultRoutes(&mut values)?;
        let devicePaths: Vec<zbus::zvariant::OwnedObjectPath> =
            takeNetworkManagerProperty(&mut values, "Devices")?
                .try_into()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if devicePaths.len() > networkManagerMaxDevicesPerConnection {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NetworkManager device count exceeds limit",
            ));
        }
        let ipv4Path = objectPathValue(&mut values, "Ip4Config")?;
        let ipv6Path = objectPathValue(&mut values, "Ip6Config")?;
        let (ipv4, ipv6) = if state == networkManagerActivatedState {
            (
                readNetworkManagerDnsFamily(
                    &connection,
                    &owner,
                    ipv4Path.as_str(),
                    "org.freedesktop.NetworkManager.IP4Config",
                )?,
                readNetworkManagerDnsFamily(
                    &connection,
                    &owner,
                    ipv6Path.as_str(),
                    "org.freedesktop.NetworkManager.IP6Config",
                )?,
            )
        } else {
            (None, None)
        };
        domainCount = domainCount
            .checked_add(
                ipv4.as_ref()
                    .map_or(0, |config| config.domains.len() + config.searches.len()),
            )
            .and_then(|count| {
                count.checked_add(
                    ipv6.as_ref()
                        .map_or(0, |config| config.domains.len() + config.searches.len()),
                )
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NetworkManager DNS count overflow",
                )
            })?;
        if domainCount > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NetworkManager active DNS domain count exceeds limit",
            ));
        }
        connections.push(networkManagerActiveDnsConnection {
            activeConnectionPath: path.to_string(),
            state,
            devicePaths: devicePaths.iter().map(ToString::to_string).collect(),
            vpn,
            defaultIpv4,
            defaultIpv6,
            ipv4,
            ipv6,
        });
    }
    if networkManagerActiveConnectionPaths(&connection, &owner)? != activeConnections {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "NetworkManager active connection set changed during DNS read",
        ));
    }
    Ok(networkManagerActiveDnsSnapshot {
        connections,
        truncated,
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

fn decodeLinkSnapshot(
    index: u32,
    mut values: HashMap<String, OwnedValue>,
) -> io::Result<crate::system::dns::dnsLinkConfiguration> {
    let dnsOverTls = values
        .remove("DNSOverTLS")
        .map(String::try_from)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let dnssec = values
        .remove("DNSSEC")
        .map(String::try_from)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let dnssecSupported = values
        .remove("DNSSECSupported")
        .map(bool::try_from)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let nativeScopesMask = values
        .remove("ScopesMask")
        .map(u64::try_from)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    for mode in [dnsOverTls.as_deref(), dnssec.as_deref()]
        .into_iter()
        .flatten()
    {
        validName(mode, true)?;
    }
    let defaultRoute: bool = takeProperty(&mut values, "DefaultRoute")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let servers: Vec<(i32, Vec<u8>, u16, String)> = takeProperty(&mut values, "DNSEx")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let domains: Vec<(String, bool)> = takeProperty(&mut values, "Domains")?
        .try_into()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if index == 0 || index > i32::MAX as u32 || domains.len() > 16384 || servers.len() > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid or excessive DNS link snapshot",
        ));
    }
    let servers = decodeServers(
        servers
            .into_iter()
            .map(|(family, bytes, port, name)| (index as i32, family, bytes, port, name))
            .collect(),
    )?;
    let domains = domains
        .into_iter()
        .map(|(name, routeOnly)| {
            validName(&name, false)?;
            Ok(dnsDomain {
                providerScope: None,
                interfaceIndex: Some(index),
                name,
                role: if routeOnly {
                    dnsDomainRole::routing
                } else {
                    dnsDomainRole::search
                },
                routeOnly: Some(routeOnly),
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    Ok(crate::system::dns::dnsLinkConfiguration {
        interfaceIndex: index,
        defaultRoute,
        dnsOverTls,
        dnssec,
        dnssecSupported,
        nativeScopesMask,
        configuration: dnsConfiguration {
            provider: "systemdResolvedLink",
            servers,
            fallbackServers: None,
            domains,
        },
    })
}

pub(crate) fn getDnsLinkConfiguration(
    index: u32,
) -> io::Result<crate::system::dns::dnsLinkConfiguration> {
    let connection = Builder::system()
        .map_err(io::Error::other)?
        .method_timeout(Duration::from_secs(3))
        .build()
        .map_err(io::Error::other)?;
    let bus = DBusProxy::new(&connection).map_err(io::Error::other)?;
    let owner = bus
        .get_name_owner(BusName::try_from("org.freedesktop.resolve1").map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    let message = connection
        .call_method(
            Some(owner.clone()),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.resolve1.Manager"),
            "GetLink",
            &(index as i32,),
        )
        .map_err(io::Error::other)?;
    let path: zbus::zvariant::OwnedObjectPath =
        message.body().deserialize().map_err(io::Error::other)?;
    let message = connection
        .call_method(
            Some(owner),
            path.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &("org.freedesktop.resolve1.Link",),
        )
        .map_err(io::Error::other)?;
    decodeLinkSnapshot(
        index,
        message.body().deserialize().map_err(io::Error::other)?,
    )
}

#[cfg(test)]
mod resolvConfChecks {
    use super::*;

    #[test]
    fn preservesNameserverOrderAndLastSearchDirective() {
        let configuration = decodeResolvConf(
            "nameserver 192.0.2.1\nsearch first.example second.example # old\ndomain final.example\nnameserver 2001:db8::53\noptions ndots:2\n",
        )
        .unwrap();
        assert_eq!(configuration.provider, "linuxResolvConf");
        assert_eq!(
            configuration
                .servers
                .iter()
                .map(|server| server.address)
                .collect::<Vec<_>>(),
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(configuration.servers[0].port, None);
        assert_eq!(configuration.servers[0].interfaceIndex, None);
        assert_eq!(
            configuration
                .domains
                .iter()
                .map(|domain| domain.name.as_str())
                .collect::<Vec<_>>(),
            ["final.example"]
        );
        assert_eq!(configuration.domains[0].routeOnly, None);
        assert_eq!(configuration.fallbackServers, None);
    }

    #[test]
    fn emptySearchDirectiveClearsEarlierList() {
        let configuration = decodeResolvConf("search corp.example\nsearch\n").unwrap();
        assert!(configuration.domains.is_empty());
    }

    #[test]
    fn malformedKnownDirectivesFailInsteadOfReturningPartialData() {
        for contents in [
            "nameserver\n",
            "nameserver not-an-ip\n",
            "nameserver 192.0.2.1 extra\n",
            "domain one.example two.example\n",
            "search a..example\n",
            "search \0\n",
        ] {
            assert_eq!(
                decodeResolvConf(contents).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn parserRejectsOversizedFilesAndSearchLists() {
        assert_eq!(
            decodeResolvConf(&"#".repeat(resolvConfMaxBytes + 1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let longSearch = format!(
            "search {}\n",
            vec!["a.example"; resolvConfMaxDomains + 1].join(" ")
        );
        assert_eq!(
            decodeResolvConf(&longSearch).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    use zbus::zvariant::Value;
    fn property<T: Into<Value<'static>>>(value: T) -> OwnedValue {
        value.into().try_into().unwrap()
    }
    #[test]
    fn linkSnapshotPreservesDefaultRoutingAndScope() {
        for defaultRoute in [false, true] {
            let values = HashMap::from([
                ("DefaultRoute".into(), property(defaultRoute)),
                (
                    "DNSEx".into(),
                    property(vec![(2i32, vec![192u8, 0, 2, 53], 0u16, String::new())]),
                ),
                ("Domains".into(), property(vec![(".".to_owned(), true)])),
            ]);
            let snapshot = decodeLinkSnapshot(7, values).unwrap();
            assert_eq!(snapshot.defaultRoute, defaultRoute);
            assert_eq!(snapshot.dnsOverTls, None);
            assert_eq!(snapshot.dnssec, None);
            assert_eq!(snapshot.dnssecSupported, None);
            assert_eq!(snapshot.nativeScopesMask, None);
            assert_eq!(snapshot.configuration.servers[0].interfaceIndex, Some(7));
            assert_eq!(snapshot.configuration.domains[0].interfaceIndex, Some(7));
            assert_eq!(snapshot.configuration.domains[0].routeOnly, Some(true));
            assert_eq!(snapshot.configuration.fallbackServers, None);
        }
        assert!(decodeLinkSnapshot(7, HashMap::new()).is_err());
        assert_eq!(
            crate::system::dns::getDnsLinkConfiguration(0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn linkSecurityPropertiesPreserveUnknownAndEmptyValues() {
        for mode in ["", "yes", "future-native-mode"] {
            for supported in [false, true] {
                let snapshot = decodeLinkSnapshot(
                    7,
                    HashMap::from([
                        ("DefaultRoute".into(), property(false)),
                        (
                            "DNSEx".into(),
                            property(Vec::<(i32, Vec<u8>, u16, String)>::new()),
                        ),
                        ("Domains".into(), property(Vec::<(String, bool)>::new())),
                        ("DNSOverTLS".into(), property(mode.to_owned())),
                        ("DNSSEC".into(), property(mode.to_owned())),
                        ("DNSSECSupported".into(), property(supported)),
                        ("ScopesMask".into(), property(u64::MAX)),
                    ]),
                )
                .unwrap();
                assert_eq!(snapshot.dnsOverTls.as_deref(), Some(mode));
                assert_eq!(snapshot.dnssec.as_deref(), Some(mode));
                assert_eq!(snapshot.dnssecSupported, Some(supported));
                assert_eq!(snapshot.nativeScopesMask, Some(u64::MAX));
            }
        }
    }
    #[test]
    fn malformedLinkSnapshotsFail() {
        let values = || {
            HashMap::from([
                ("DefaultRoute".into(), property(false)),
                (
                    "DNSEx".into(),
                    property(Vec::<(i32, Vec<u8>, u16, String)>::new()),
                ),
                ("Domains".into(), property(Vec::<(String, bool)>::new())),
            ])
        };
        for index in [0, i32::MAX as u32 + 1] {
            assert_eq!(
                decodeLinkSnapshot(index, values()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                crate::system::dns::getDnsLinkConfiguration(index)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for (name, value) in [
            ("DefaultRoute", property(1u32)),
            ("DNSOverTLS", property(true)),
            ("DNSSEC", property("bad\0mode".to_owned())),
            ("DNSSEC", property("x".repeat(256))),
            ("DNSSECSupported", property("yes".to_owned())),
            ("ScopesMask", property(1u32)),
            (
                "DNSEx",
                property(vec![(2i32, vec![0u8; 16], 53u16, String::new())]),
            ),
            ("Domains", property(vec![("bad\0domain".to_owned(), false)])),
            ("Domains", property(vec![("a".to_owned(), false); 16385])),
        ] {
            let mut snapshot = values();
            snapshot.insert(name.into(), value);
            assert_eq!(
                decodeLinkSnapshot(7, snapshot).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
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
    fn networkManagerDnsEntriesPreservePriorityScopeAndVpnEvidence() {
        let rows = vec![
            HashMap::from([
                (
                    "nameservers".into(),
                    property(vec!["192.0.2.53".to_owned()]),
                ),
                ("priority".into(), property(-50i32)),
                ("interface".into(), property("tun0".to_owned())),
                ("vpn".into(), property(true)),
            ]),
            HashMap::from([
                (
                    "nameservers".into(),
                    property(vec!["2001:db8::53".to_owned()]),
                ),
                ("priority".into(), property(100i32)),
            ]),
        ];
        let snapshot =
            decodeNetworkManagerSnapshot("default".into(), "symlink".into(), rows).unwrap();
        assert_eq!(snapshot.mode, "default");
        assert_eq!(snapshot.rcManager, "symlink");
        assert_eq!(snapshot.entries[0].priority, -50);
        assert_eq!(snapshot.entries[0].interface.as_deref(), Some("tun0"));
        assert_eq!(snapshot.entries[0].vpn, Some(true));
        assert_eq!(
            snapshot.entries[0].servers,
            ["192.0.2.53".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(snapshot.entries[1].vpn, None);
        assert_eq!(
            snapshot.entries[1].servers,
            ["2001:db8::53".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn networkManagerDnsFamilyPreservesRoutingAndSearchDomains() {
        let values = HashMap::from([
            ("DnsPriority".into(), property(-100i32)),
            (
                "Domains".into(),
                property(vec!["corp.example".to_owned(), "~.".to_owned()]),
            ),
            ("Searches".into(), property(vec!["corp.example".to_owned()])),
        ]);
        let configuration = decodeNetworkManagerDnsFamily(values).unwrap();
        assert_eq!(configuration.priority, -100);
        assert_eq!(configuration.domains, ["corp.example", "~."]);
        assert_eq!(configuration.searches, ["corp.example"]);
    }

    #[test]
    fn networkManagerDnsFamilyRejectsMalformedOrExcessiveDomains() {
        let values = HashMap::from([
            ("DnsPriority".into(), property(0i32)),
            ("Domains".into(), property(vec!["bad\0name".to_owned()])),
            ("Searches".into(), property(Vec::<String>::new())),
        ]);
        assert_eq!(
            decodeNetworkManagerDnsFamily(values).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn networkManagerMalformedDnsDataIsRejected() {
        let malformed = HashMap::from([
            ("nameservers".into(), property(vec!["localhost".to_owned()])),
            ("priority".into(), property(0i32)),
        ]);
        assert_eq!(
            decodeNetworkManagerEntry(malformed).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let missing = HashMap::new();
        assert_eq!(
            decodeNetworkManagerEntry(missing).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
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
