//! Pure IP Helper field translation; no Windows API execution in this module.
#![allow(non_snake_case)]
use crate::system::sockets::{
    associationBasis, processAssociation, socketEndpoint, socketRecord, tcpState,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
pub(super) fn ipv4(address: u32, port: u32) -> socketEndpoint {
    socketEndpoint {
        address: IpAddr::V4(Ipv4Addr::from(address.to_ne_bytes())),
        port: u16::from_be(port as u16),
        scopeId: None,
    }
}
pub(super) fn ipv6(address: [u8; 16], port: u32, scope: u32) -> socketEndpoint {
    socketEndpoint {
        address: IpAddr::V6(Ipv6Addr::from(address)),
        port: u16::from_be(port as u16),
        scopeId: Some(scope),
    }
}
fn state(code: u32) -> tcpState {
    // IP Helper MIB_TCP_STATE values differ from Linux's state numbers.
    match code {
        1 => tcpState::closed,
        2 => tcpState::listening,
        3 => tcpState::synSent,
        4 => tcpState::synReceived,
        5 => tcpState::established,
        6 => tcpState::finWait1,
        7 => tcpState::finWait2,
        8 => tcpState::closeWait,
        9 => tcpState::closing,
        10 => tcpState::lastAck,
        11 => tcpState::timeWait,
        12 => tcpState::deleteTcb,
        _ => tcpState::unknown,
    }
}
fn associations(pid: u32) -> Option<Vec<processAssociation>> {
    (pid != 0).then(|| {
        vec![processAssociation {
            processId: pid,
            basis: associationBasis::nativeTablePid,
        }]
    })
}
pub(super) fn tcp(
    local: socketEndpoint,
    remote: socketEndpoint,
    nativeState: u32,
    pid: u32,
) -> socketRecord {
    let state = state(nativeState);
    let peer =
        if state == tcpState::listening || (remote.address.is_unspecified() && remote.port == 0) {
            None
        } else {
            Some(remote)
        };
    socketRecord {
        processAssociations: associations(pid),
        localEndpoint: local,
        remoteEndpoint: peer,
        tcpState: Some(state),
        nativeState: Some(nativeState),
        interfaceIndex: None,
        nativeCookie: None,
        nativeInode: None,
        nativeUid: None,
    }
}
pub(super) fn udp(local: socketEndpoint, pid: u32) -> socketRecord {
    socketRecord {
        processAssociations: associations(pid),
        localEndpoint: local,
        remoteEndpoint: None,
        tcpState: None,
        nativeState: None,
        interfaceIndex: None,
        nativeCookie: None,
        nativeInode: None,
        nativeUid: None,
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn byteOrderScopeAndPidEvidence() {
        let local = ipv4(
            u32::from_ne_bytes([192, 0, 2, 1]),
            u32::from(443u16.to_be()) | 0xabcd0000,
        );
        assert_eq!(local.address, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(local.port, 443);
        let peer = ipv6(
            "fe80::53".parse::<Ipv6Addr>().unwrap().octets(),
            u32::from(53u16.to_be()),
            7,
        );
        assert_eq!(peer.scopeId, Some(7));
        assert_eq!(peer.port, 53);
        let record = tcp(local, peer, 5, 42);
        assert_eq!(record.tcpState, Some(tcpState::established));
        assert_eq!(
            record.processAssociations.unwrap(),
            vec![processAssociation {
                processId: 42,
                basis: associationBasis::nativeTablePid
            }]
        );
        assert_eq!(
            (record.nativeCookie, record.nativeInode, record.nativeUid),
            (None, None, None)
        );
    }
    #[test]
    fn listenersAndUdpDoNotInventPeers() {
        let local = ipv4(0, 0);
        let peer = ipv4(
            u32::from_ne_bytes([203, 0, 113, 1]),
            u32::from(8080u16.to_be()),
        );
        assert_eq!(tcp(local.clone(), peer, 2, 0).remoteEndpoint, None);
        let record = udp(local.clone(), 0);
        assert_eq!(record.processAssociations, None);
        assert_eq!(record.remoteEndpoint, None);
        assert_eq!(record.tcpState, None);
        assert_eq!(
            tcp(local.clone(), local.clone(), u32::MAX, 1).tcpState,
            Some(tcpState::unknown)
        );
        assert_eq!(
            tcp(local.clone(), local, 12, 1).tcpState,
            Some(tcpState::deleteTcb)
        );
    }
}
