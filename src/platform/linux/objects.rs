//! Static single next-hop objects; no replacement or dependent-object teardown.
#![allow(non_snake_case)]
use crate::{
    control::routes::{nextHopSpec, routeAction},
    system::{addressFamily, nexthops::nextHopSnapshot, routes::routeSnapshot},
};
use netlink_packet_core::{NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST};
use std::{io, time::Instant};
pub(super) fn attribute(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
    bytes.extend_from_slice(&((value.len() + 4) as u16).to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(value);
    bytes.resize((bytes.len() + 3) & !3, 0);
}
pub(super) fn envelope(id: u32, action: routeAction, port: u32) -> Vec<u8> {
    // The pinned route-message crate has no nhmsg envelope; Linux UAPI fixes it at8 bytes.
    let mut bytes = vec![0; 24];
    let adding = action == routeAction::add;
    bytes[4..6].copy_from_slice(&(if adding { 104u16 } else { 105 }).to_ne_bytes());
    let flags = NLM_F_REQUEST | NLM_F_ACK | if adding { NLM_F_CREATE | NLM_F_EXCL } else { 0 };
    bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
    bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
    bytes[12..16].copy_from_slice(&port.to_ne_bytes());
    if adding {
        bytes[18] = 4;
    }
    attribute(&mut bytes, 1, &id.to_ne_bytes());
    bytes
}
fn request(spec: &nextHopSpec, action: routeAction, port: u32) -> Vec<u8> {
    let mut bytes = envelope(spec.id, action, port);
    let adding = action == routeAction::add;
    if adding {
        bytes[16] = if spec.family == addressFamily::ipv4 {
            2
        } else {
            10
        };
        attribute(&mut bytes, 5, &spec.interfaceIndex.to_ne_bytes());
        if let Some(gateway) = spec.gateway {
            match gateway {
                std::net::IpAddr::V4(value) => attribute(&mut bytes, 6, &value.octets()),
                std::net::IpAddr::V6(value) => attribute(&mut bytes, 6, &value.octets()),
            }
        }
    }
    let length = bytes.len() as u32;
    bytes[..4].copy_from_slice(&length.to_ne_bytes());
    bytes
}
fn verifyObject(spec: &nextHopSpec, snapshot: &nextHopSnapshot) -> io::Result<()> {
    if snapshot.truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete next-hop deletion preflight",
        ));
    }
    let mut candidates = snapshot.records.iter().filter(|row| row.id == spec.id);
    let row = candidates
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Next-hop object not found"))?;
    if candidates.next().is_some()
        || row.nativeFamily
            != if spec.family == addressFamily::ipv4 {
                2
            } else {
                10
            }
        || row.nativeProtocol != 4
        || row.nativeFlags != 0
        || row.interfaceIndex != Some(spec.interfaceIndex)
        || row.gateway != spec.gateway
        || row.blackhole
        || row.forwardingDatabase
        || row.groupType.is_some()
        || !row.members.is_empty()
        || row.resilient.is_some()
        || row.nativeOperationFlags.is_some()
        || !row.unhandledAttributes.is_empty()
        || snapshot
            .records
            .iter()
            .any(|other| other.members.iter().any(|member| member.id == spec.id))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Next-hop object differs, is referenced or is unsupported",
        ));
    }
    Ok(())
}
pub(super) fn verifyRoutes(id: u32, snapshot: &routeSnapshot) -> io::Result<()> {
    if snapshot.truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete route-reference preflight",
        ));
    }
    if snapshot.records.iter().any(|row| row.nextHopId == Some(id)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Next-hop object still has route references",
        ));
    }
    Ok(())
}
pub(crate) fn change(deadline: Instant, spec: &nextHopSpec, action: routeAction) -> io::Result<()> {
    if action == routeAction::delete {
        let result = (|| {
            let snapshot = super::nexthops::listNextHopObjects(deadline, 16384)?;
            verifyObject(spec, &snapshot)?;
            for family in [addressFamily::ipv4, addressFamily::ipv6] {
                verifyRoutes(
                    spec.id,
                    &super::routes::listRoutes(family, deadline, 16384)?,
                )?;
            }
            Ok(())
        })();
        crate::control::finishChange(deadline, result, false, false)?;
    }
    super::configure::applyRequest(deadline, |port| request(spec, action, port))
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn deletionRejectsIncompleteForeignGroupedAndReferencedObjects() {
        use crate::system::nexthops::{nextHopMember, nextHopObject};
        let spec = nextHopSpec {
            id: 42,
            family: addressFamily::ipv4,
            interfaceIndex: 1,
            gateway: None,
        };
        let row = nextHopObject {
            id: 42,
            nativeFamily: 2,
            nativeScope: 253,
            nativeProtocol: 4,
            nativeFlags: 0,
            interfaceIndex: Some(1),
            gateway: None,
            blackhole: false,
            forwardingDatabase: false,
            groupType: None,
            members: Vec::new(),
            nativeOperationFlags: None,
            resilient: None,
            unhandledAttributes: Vec::new(),
        };
        let snapshot = nextHopSnapshot {
            provider: "fixture",
            records: vec![row],
            truncated: false,
        };
        verifyObject(&spec, &snapshot).unwrap();
        for field in 0..11 {
            let mut bad = snapshot.clone();
            match field {
                0 => bad.truncated = true,
                1 => bad.records.clear(),
                2 => bad.records.push(bad.records[0].clone()),
                3 => bad.records[0].nativeProtocol = 3,
                4 => bad.records[0].nativeFlags = 1,
                5 => bad.records[0].interfaceIndex = Some(2),
                6 => bad.records[0].gateway = Some("192.0.2.1".parse().unwrap()),
                7 => bad.records[0].blackhole = true,
                8 => bad.records[0].unhandledAttributes.push(99),
                9 => bad.records[0].forwardingDatabase = true,
                _ => {
                    let mut group = bad.records[0].clone();
                    group.id = 43;
                    group.members.push(nextHopMember {
                        id: 42,
                        nativeWeightLow: 0,
                        nativeWeightHigh: 0,
                        nativeReserved: 0,
                    });
                    bad.records.push(group);
                }
            }
            assert!(verifyObject(&spec, &bad).is_err(), "admitted field {field}");
        }
        let mut routes = routeSnapshot {
            provider: "fixture",
            family: addressFamily::ipv4,
            records: Vec::new(),
            truncated: false,
        };
        verifyRoutes(42, &routes).unwrap();
        routes.truncated = true;
        assert!(verifyRoutes(42, &routes).is_err());
    }
    #[test]
    fn exactNativeEnvelopeAndExclusiveAdd() {
        for (family, gateway) in [
            (addressFamily::ipv4, "192.0.2.1"),
            (addressFamily::ipv6, "2001:db8::1"),
        ] {
            let spec = nextHopSpec {
                id: 42,
                family,
                interfaceIndex: 7,
                gateway: Some(gateway.parse().unwrap()),
            };
            let bytes = request(&spec, routeAction::add, 73);
            assert_eq!(
                u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize,
                bytes.len()
            );
            assert_eq!(u16::from_ne_bytes(bytes[4..6].try_into().unwrap()), 104);
            assert_eq!(
                u16::from_ne_bytes(bytes[6..8].try_into().unwrap()),
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
            );
            assert_eq!(&bytes[17..24], &[0, 4, 0, 0, 0, 0, 0]);
            assert_eq!(&bytes[28..32], &42u32.to_ne_bytes());
            assert_eq!(&bytes[36..40], &7u32.to_ne_bytes());
            assert_eq!(
                &bytes[44..],
                match spec.gateway.unwrap() {
                    std::net::IpAddr::V4(ref v) => v.octets().to_vec(),
                    std::net::IpAddr::V6(ref v) => v.octets().to_vec(),
                }
            );
            let deleted = request(&spec, routeAction::delete, 73);
            assert_eq!(deleted.len(), 32);
            assert_eq!(&deleted[16..24], &[0; 8]);
            assert_eq!(u16::from_ne_bytes(deleted[4..6].try_into().unwrap()), 105);
            assert_eq!(
                u16::from_ne_bytes(deleted[6..8].try_into().unwrap()),
                NLM_F_REQUEST | NLM_F_ACK
            );
        }
    }
}
