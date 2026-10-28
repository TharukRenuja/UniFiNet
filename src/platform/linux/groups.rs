//! Static weighted groups, preserving native order, kind and configuration readback.
#![allow(non_snake_case)]
use crate::{
    control::routes::{nextHopGroupSpec, resilientNextHopOptions, routeAction},
    system::{
        addressFamily,
        nexthops::{nextHopObject, nextHopSnapshot},
    },
};
use std::{io, time::Instant};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn request(
    spec: &nextHopGroupSpec,
    action: routeAction,
    port: u32,
    options: Option<&resilientNextHopOptions>,
) -> Vec<u8> {
    let mut bytes = super::objects::envelope(spec.id, action, port);
    if action == routeAction::add {
        let mut members = Vec::with_capacity(spec.members.len() * 8);
        for member in &spec.members {
            members.extend_from_slice(&member.id.to_ne_bytes());
            members.extend_from_slice(&(member.weight - 1).to_le_bytes());
            members.extend_from_slice(&[0; 2]);
        }
        // Weight fields are two ordered bytes, unlike native-endian IDs/type words.
        super::objects::attribute(&mut bytes, 2, &members);
        super::objects::attribute(
            &mut bytes,
            3,
            &(if options.is_some() { 1u16 } else { 0 }).to_ne_bytes(),
        );
        if let Some(options) = options {
            let mut nested = Vec::new();
            super::objects::attribute(&mut nested, 1, &options.bucketCount.to_ne_bytes());
            super::objects::attribute(&mut nested, 2, &options.idleTimerClockTicks.to_ne_bytes());
            super::objects::attribute(
                &mut nested,
                3,
                &options.unbalancedTimerClockTicks.to_ne_bytes(),
            );
            super::objects::attribute(&mut bytes, 12 | 0x8000, &nested);
        }
    }
    let length = bytes.len() as u32;
    bytes[..4].copy_from_slice(&length.to_ne_bytes());
    bytes
}
fn replacementRequest(
    spec: &nextHopGroupSpec,
    port: u32,
    options: Option<&resilientNextHopOptions>,
) -> Vec<u8> {
    let mut bytes = request(spec, routeAction::add, port, options);
    let flags = netlink_packet_core::NLM_F_REQUEST
        | netlink_packet_core::NLM_F_ACK
        | netlink_packet_core::NLM_F_REPLACE;
    bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
    bytes
}
pub(crate) fn replace(
    deadline: Instant,
    expected: &nextHopGroupSpec,
    replacement: &nextHopGroupSpec,
) -> io::Result<()> {
    replaceGroup(deadline, expected, None, replacement, None)
}
pub(crate) fn replaceResilient(
    deadline: Instant,
    expected: &nextHopGroupSpec,
    expectedOptions: &resilientNextHopOptions,
    replacement: &nextHopGroupSpec,
    replacementOptions: &resilientNextHopOptions,
) -> io::Result<()> {
    replaceGroup(
        deadline,
        expected,
        Some(expectedOptions),
        replacement,
        Some(replacementOptions),
    )
}
fn replaceGroup(
    deadline: Instant,
    expected: &nextHopGroupSpec,
    expectedOptions: Option<&resilientNextHopOptions>,
    replacement: &nextHopGroupSpec,
    replacementOptions: Option<&resilientNextHopOptions>,
) -> io::Result<()> {
    let preflight = (|| {
        let snapshot = super::nexthops::listNextHopObjects(deadline, 16384)?;
        verifyGroup(expected, &snapshot, expectedOptions)?;
        verifyMembers(replacement, &snapshot)
    })();
    crate::control::finishChange(deadline, preflight, false, false)?;
    super::configure::applyRequest(deadline, |port| {
        replacementRequest(replacement, port, replacementOptions)
    })?;
    let readback = super::nexthops::listNextHopObjects(deadline, 16384)
        .and_then(|snapshot| verifyGroup(replacement, &snapshot, replacementOptions));
    crate::control::finishChange(deadline, readback, true, true)
}
fn unique(snapshot: &nextHopSnapshot, id: u32) -> io::Result<&nextHopObject> {
    if snapshot.truncated {
        return Err(invalid("Incomplete next-hop group preflight"));
    }
    let mut found = snapshot.records.iter().filter(|row| row.id == id);
    let row = found
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Next-hop member/group missing"))?;
    if found.next().is_some() {
        return Err(invalid("Ambiguous next-hop identity"));
    }
    Ok(row)
}
fn verifyMembers(spec: &nextHopGroupSpec, snapshot: &nextHopSnapshot) -> io::Result<()> {
    for member in &spec.members {
        let row = unique(snapshot, member.id)?;
        if !row.members.is_empty()
            || row.groupType.is_some()
            || row.resilient.is_some()
            || row.blackhole
            || row.forwardingDatabase
        {
            return Err(invalid(
                "Group member is not a supported single-path next hop",
            ));
        }
    }
    Ok(())
}
fn verifyGroup(
    spec: &nextHopGroupSpec,
    snapshot: &nextHopSnapshot,
    options: Option<&resilientNextHopOptions>,
) -> io::Result<()> {
    let row = unique(snapshot, spec.id)?;
    let metadataMatches = match (options, row.resilient.as_ref()) {
        (None, None) => true,
        (Some(options), Some(native)) => {
            native.bucketCount == Some(options.bucketCount)
                && native.idleTimerClockTicks == Some(options.idleTimerClockTicks)
                && native.unbalancedTimerClockTicks == Some(options.unbalancedTimerClockTicks)
                && native.unhandledAttributes.is_empty()
        }
        _ => false,
    };
    if row.nativeFamily != 0
        || row.nativeScope != 0
        || row.nativeProtocol != 4
        || row.nativeFlags != 0
        || row.interfaceIndex.is_some()
        || row.gateway.is_some()
        || row.blackhole
        || row.forwardingDatabase
        || row.groupType != Some(if options.is_some() { 1 } else { 0 })
        || !metadataMatches
        || !row.unhandledAttributes.is_empty()
        || row.nativeOperationFlags.unwrap_or(0) & !0x80000000 != 0
        || row.members.len() != spec.members.len()
        || row
            .members
            .iter()
            .zip(&spec.members)
            .any(|(native, wanted)| {
                native.id != wanted.id
                    || native.nativeReserved != 0
                    || native.nativeWeightLow != (wanted.weight - 1) as u8
                    || native.nativeWeightHigh != ((wanted.weight - 1) >> 8) as u8
                    || (wanted.weight > 256 && row.nativeOperationFlags != Some(0x80000000))
            })
    {
        return Err(invalid(
            "Group shape or native weights differ or are unverified",
        ));
    }
    Ok(())
}
pub(crate) fn change(
    deadline: Instant,
    spec: &nextHopGroupSpec,
    action: routeAction,
) -> io::Result<()> {
    changeGroup(deadline, spec, action, None)
}
pub(crate) fn changeResilient(
    deadline: Instant,
    spec: &nextHopGroupSpec,
    options: &resilientNextHopOptions,
    action: routeAction,
) -> io::Result<()> {
    changeGroup(deadline, spec, action, Some(options))
}
fn changeGroup(
    deadline: Instant,
    spec: &nextHopGroupSpec,
    action: routeAction,
    options: Option<&resilientNextHopOptions>,
) -> io::Result<()> {
    let preflight = (|| {
        let snapshot = super::nexthops::listNextHopObjects(deadline, 16384)?;
        if action == routeAction::add {
            return verifyMembers(spec, &snapshot);
        }
        verifyGroup(spec, &snapshot, options)?;
        if snapshot
            .records
            .iter()
            .any(|row| row.members.iter().any(|member| member.id == spec.id))
        {
            return Err(invalid("Next-hop group is still referenced by a group"));
        }
        for family in [addressFamily::ipv4, addressFamily::ipv6] {
            super::objects::verifyRoutes(
                spec.id,
                &super::routes::listRoutes(family, deadline, 16384)?,
            )?;
        }
        Ok(())
    })();
    crate::control::finishChange(deadline, preflight, false, false)?;
    super::configure::applyRequest(deadline, |port| request(spec, action, port, options))?;
    if action == routeAction::add {
        let readback = super::nexthops::listNextHopObjects(deadline, 16384)
            .and_then(|snapshot| verifyGroup(spec, &snapshot, options));
        crate::control::finishChange(deadline, readback, true, true)?;
    }
    Ok(())
}
#[cfg(test)]
mod checks {
    use super::*;
    use crate::{control::routes::nextHopGroupMember, system::nexthops::nextHopMember};
    fn spec() -> nextHopGroupSpec {
        nextHopGroupSpec {
            id: 43,
            members: vec![
                nextHopGroupMember { id: 41, weight: 1 },
                nextHopGroupMember {
                    id: 42,
                    weight: 65535,
                },
            ],
        }
    }
    fn snapshot() -> nextHopSnapshot {
        nextHopSnapshot {
            provider: "fixture",
            truncated: false,
            records: vec![nextHopObject {
                id: 43,
                nativeFamily: 0,
                nativeScope: 0,
                nativeProtocol: 4,
                nativeFlags: 0,
                interfaceIndex: None,
                gateway: None,
                blackhole: false,
                forwardingDatabase: false,
                groupType: Some(0),
                resilient: None,
                nativeOperationFlags: Some(0x80000000),
                members: vec![
                    nextHopMember {
                        id: 41,
                        nativeWeightLow: 0,
                        nativeWeightHigh: 0,
                        nativeReserved: 0,
                    },
                    nextHopMember {
                        id: 42,
                        nativeWeightLow: 254,
                        nativeWeightHigh: 255,
                        nativeReserved: 0,
                    },
                ],
                unhandledAttributes: Vec::new(),
            }],
        }
    }
    #[test]
    fn resilientNestAndConfigurationReadbackRemainDistinctFromDynamicTime() {
        let options = resilientNextHopOptions {
            bucketCount: 63,
            idleTimerClockTicks: 100,
            unbalancedTimerClockTicks: 200,
        };
        let bytes = request(&spec(), routeAction::add, 73, Some(&options));
        let attrs = netlink_packet_core::NlasIterator::new(&bytes[24..])
            .map(|value| value.unwrap())
            .collect::<Vec<_>>();
        let nested = attrs.iter().find(|value| value.kind() == 12).unwrap();
        assert!(nested.nested_flag());
        let values = netlink_packet_core::NlasIterator::new(nested.value())
            .map(|value| {
                let value = value.unwrap();
                (value.kind(), value.value().to_vec())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            values,
            vec![
                (1, 63u16.to_ne_bytes().to_vec()),
                (2, 100u32.to_ne_bytes().to_vec()),
                (3, 200u32.to_ne_bytes().to_vec())
            ]
        );
        let mut current = snapshot();
        current.records[0].groupType = Some(1);
        current.records[0].resilient = Some(crate::system::nexthops::resilientGroup {
            bucketCount: Some(63),
            idleTimerClockTicks: Some(100),
            unbalancedTimerClockTicks: Some(200),
            unbalancedTimeClockTicks: Some(999),
            unhandledAttributes: Vec::new(),
        });
        verifyGroup(&spec(), &current, Some(&options)).unwrap();
        assert!(verifyGroup(&spec(), &current, None).is_err());
        for field in 0..4 {
            let mut bad = current.clone();
            let data = bad.records[0].resilient.as_mut().unwrap();
            match field {
                0 => data.bucketCount = Some(64),
                1 => data.idleTimerClockTicks = Some(101),
                2 => data.unbalancedTimerClockTicks = None,
                _ => data.unhandledAttributes.push(99),
            }
            assert!(verifyGroup(&spec(), &bad, Some(&options)).is_err());
        }
    }
    #[test]
    fn replacementRetainsPayloadButNeverRequestsCreation() {
        let bytes = replacementRequest(&spec(), 73, None);
        let create = request(&spec(), routeAction::add, 73, None);
        assert_eq!(&bytes[16..], &create[16..]);
        let flags = u16::from_ne_bytes(bytes[6..8].try_into().unwrap());
        assert_eq!(
            flags,
            netlink_packet_core::NLM_F_REQUEST
                | netlink_packet_core::NLM_F_ACK
                | netlink_packet_core::NLM_F_REPLACE
        );
        assert_eq!(
            flags & (netlink_packet_core::NLM_F_CREATE | netlink_packet_core::NLM_F_EXCL),
            0
        );
    }
    #[test]
    fn exactWeightBytesAndReservedZeros() {
        let bytes = request(&spec(), routeAction::add, 73, None);
        assert_eq!(&bytes[16..24], &[0, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(&bytes[36..40], &41u32.to_ne_bytes());
        assert_eq!(&bytes[40..44], &[0; 4]);
        assert_eq!(&bytes[44..48], &42u32.to_ne_bytes());
        assert_eq!(&bytes[48..52], &[254, 255, 0, 0]);
        assert_eq!(request(&spec(), routeAction::delete, 73, None).len(), 32);
    }
    #[test]
    fn readbackRejectsUnknownWeightSemanticsIncompleteAndForeignGroups() {
        verifyGroup(&spec(), &snapshot(), None).unwrap();
        for field in 0..9 {
            let mut bad = snapshot();
            match field {
                0 => bad.truncated = true,
                1 => bad.records[0].nativeOperationFlags = None,
                2 => bad.records[0].members[1].nativeWeightHigh = 0,
                3 => bad.records[0].members[0].nativeReserved = 1,
                4 => bad.records[0].groupType = Some(1),
                5 => bad.records[0].unhandledAttributes.push(99),
                6 => bad.records[0].nativeProtocol = 3,
                7 => bad.records[0].nativeOperationFlags = Some(1),
                _ => bad.records[0].members.reverse(),
            }
            assert!(
                verifyGroup(&spec(), &bad, None).is_err(),
                "admitted field {field}"
            );
        }
        assert!(verifyMembers(&spec(), &snapshot()).is_err());
    }
}
