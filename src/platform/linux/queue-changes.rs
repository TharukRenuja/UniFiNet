#![allow(non_snake_case)]
use crate::control::queues::tbfRequest;
use netlink_packet_core::{DefaultNla, NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::{
    RouteNetlinkMessage,
    tc::{TcAttribute, TcMessage},
};
use std::{io, time::Instant};
fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let length = value.len() + 4;
    let mut bytes = vec![0; (length + 3) & !3];
    bytes[..2].copy_from_slice(&(length as u16).to_ne_bytes());
    bytes[2..4].copy_from_slice(&kind.to_ne_bytes());
    bytes[4..length].copy_from_slice(value);
    bytes
}
fn message(request: tbfRequest) -> TcMessage {
    let mut parameters = vec![0u8; 36];
    parameters[1] = 1; // TC_LINKLAYER_ETHERNET; modern BURST avoids legacy tick conversion.
    parameters[8..12]
        .copy_from_slice(&(request.rateBytesPerSecond.min(u32::MAX as u64) as u32).to_ne_bytes());
    parameters[24..28].copy_from_slice(&request.backlogBytes.to_ne_bytes());
    let mut options = attribute(1, &parameters);
    options.extend(attribute(4, &request.rateBytesPerSecond.to_ne_bytes()));
    options.extend(attribute(6, &request.burstBytes.to_ne_bytes()));
    let mut message = TcMessage::default();
    message.header.index = request.interfaceIndex as i32;
    message.header.handle = request.handle.into();
    message.header.parent = u32::MAX.into();
    message.attributes.push(TcAttribute::Kind("tbf".into()));
    message
        .attributes
        .push(TcAttribute::Other(DefaultNla::new(2, options)));
    message
}
pub(crate) fn create(deadline: Instant, request: tbfRequest) -> io::Result<()> {
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::NewQueueDiscipline(message(request)),
        NLM_F_CREATE | NLM_F_EXCL,
    )
}
pub(crate) fn remove(deadline: Instant, index: u32, handle: u32) -> io::Result<()> {
    let mut message = TcMessage::default();
    message.header.index = index as i32;
    message.header.handle = handle.into();
    message.header.parent = u32::MAX.into();
    message.attributes.push(TcAttribute::Kind("tbf".into()));
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::DelQueueDiscipline(message),
        0,
    )
}
#[cfg(test)]
mod checks {
    use super::*;
    use netlink_packet_core::Emitable;
    #[test]
    fn encoding() {
        let message = message(tbfRequest {
            interfaceIndex: 7,
            handle: 0x12340000,
            rateBytesPerSecond: 5_000_000_000,
            burstBytes: 65536,
            backlogBytes: 131072,
        });
        let mut bytes = vec![0; message.buffer_len()];
        message.emit(&mut bytes);
        assert_eq!(i32::from_ne_bytes(bytes[4..8].try_into().unwrap()), 7);
        assert_eq!(
            u32::from_ne_bytes(bytes[8..12].try_into().unwrap()),
            0x12340000
        );
        use netlink_packet_core::NlasIterator;
        let attributes = NlasIterator::new(&bytes[20..])
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(attributes.len(), 2);
        assert_eq!(attributes[0].value(), b"tbf\0");
        let nested = NlasIterator::new(attributes[1].value())
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(
            nested.iter().map(|n| n.kind()).collect::<Vec<_>>(),
            [1, 4, 6]
        );
        assert_eq!(nested[0].value().len(), 36);
        assert_eq!(&nested[0].value()[24..28], &131072u32.to_ne_bytes());
        assert_eq!(nested[1].value(), 5_000_000_000u64.to_ne_bytes());
        assert_eq!(nested[2].value(), 65536u32.to_ne_bytes());
    }
}

fn fairMessage(request: crate::control::queues::fairQueueRequest) -> TcMessage {
    let mut options = Vec::new();
    for (kind, value) in [
        (1, request.targetMicros),
        (2, request.packetLimit),
        (3, request.intervalMicros),
        (4, u32::from(request.ecn)),
        (9, request.memoryLimitBytes),
    ] {
        options.extend(attribute(kind, &value.to_ne_bytes()));
    }
    let mut message = TcMessage::default();
    message.header.index = request.interfaceIndex as i32;
    message.header.handle = request.handle.into();
    message.header.parent = u32::MAX.into();
    message
        .attributes
        .push(TcAttribute::Kind("fq_codel".into()));
    message
        .attributes
        .push(TcAttribute::Other(DefaultNla::new(2, options)));
    message
}
pub(crate) fn createFair(
    deadline: Instant,
    request: crate::control::queues::fairQueueRequest,
) -> io::Result<()> {
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::NewQueueDiscipline(fairMessage(request)),
        NLM_F_CREATE | NLM_F_EXCL,
    )
}
pub(crate) fn removeFair(deadline: Instant, index: u32, handle: u32) -> io::Result<()> {
    let mut message = TcMessage::default();
    message.header.index = index as i32;
    message.header.handle = handle.into();
    message.header.parent = u32::MAX.into();
    message
        .attributes
        .push(TcAttribute::Kind("fq_codel".into()));
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::DelQueueDiscipline(message),
        0,
    )
}

#[cfg(test)]
mod fairChecks {
    use super::*;
    use netlink_packet_core::{Emitable, NlasIterator};
    #[test]
    fn fairQueueNativeOptionsKeepUnits() {
        let message = fairMessage(crate::control::queues::fairQueueRequest {
            interfaceIndex: 7,
            handle: 0x12340000,
            packetLimit: 1024,
            memoryLimitBytes: 1048576,
            targetMicros: 5000,
            intervalMicros: 100000,
            ecn: true,
        });
        let mut bytes = vec![0; message.buffer_len()];
        message.emit(&mut bytes);
        assert_eq!(i32::from_ne_bytes(bytes[4..8].try_into().unwrap()), 7);
        assert_eq!(
            u32::from_ne_bytes(bytes[8..12].try_into().unwrap()),
            0x12340000
        );
        let attributes = NlasIterator::new(&bytes[20..])
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(attributes[0].value(), b"fq_codel\0");
        let values = NlasIterator::new(attributes[1].value())
            .map(|value| {
                let value = value.unwrap();
                (
                    value.kind(),
                    u32::from_ne_bytes(value.value().try_into().unwrap()),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            values,
            [(1, 5000), (2, 1024), (3, 100000), (4, 1), (9, 1048576)]
        );
    }
}

fn fifoMessage(index: u32, handle: u32, kind: crate::control::queues::fifoQueueKind) -> TcMessage {
    use crate::control::queues::fifoQueueKind;
    let mut message = TcMessage::default();
    message.header.index = index as i32;
    message.header.handle = handle.into();
    message.header.parent = u32::MAX.into();
    message.attributes.push(TcAttribute::Kind(
        match kind {
            fifoQueueKind::packets => "pfifo",
            fifoQueueKind::bytes => "bfifo",
        }
        .into(),
    ));
    message
}
fn fifoCreateMessage(request: crate::control::queues::fifoQueueRequest) -> TcMessage {
    let mut message = fifoMessage(request.interfaceIndex, request.handle, request.kind);
    // TCA_OPTIONS is a flat tc_fifo_qopt, not nested attributes.
    message.attributes.push(TcAttribute::Other(DefaultNla::new(
        2,
        request.limit.to_ne_bytes().to_vec(),
    )));
    message
}
pub(crate) fn createFifo(
    deadline: Instant,
    request: crate::control::queues::fifoQueueRequest,
) -> io::Result<()> {
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::NewQueueDiscipline(fifoCreateMessage(request)),
        NLM_F_CREATE | NLM_F_EXCL,
    )
}
pub(crate) fn removeFifo(
    deadline: Instant,
    index: u32,
    handle: u32,
    kind: crate::control::queues::fifoQueueKind,
) -> io::Result<()> {
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::DelQueueDiscipline(fifoMessage(index, handle, kind)),
        0,
    )
}
#[cfg(test)]
mod fifoChecks {
    use super::*;
    use crate::control::queues::fifoQueueKind;
    use netlink_packet_core::{Emitable, NlasIterator};
    #[test]
    fn fifoLimitUsesFlatNativeU32ForBothUnits() {
        for kind in [fifoQueueKind::packets, fifoQueueKind::bytes] {
            for limit in [0, 64, u32::MAX] {
                let message = fifoCreateMessage(crate::control::queues::fifoQueueRequest {
                    interfaceIndex: 7,
                    handle: 0x12340000,
                    kind,
                    limit,
                });
                let mut bytes = vec![0; message.buffer_len()];
                message.emit(&mut bytes);
                let attributes = NlasIterator::new(&bytes[20..])
                    .map(Result::unwrap)
                    .collect::<Vec<_>>();
                assert_eq!(attributes.len(), 2);
                assert_eq!(attributes[1].kind(), 2);
                assert_eq!(attributes[1].value(), limit.to_ne_bytes());
            }
        }
    }
    #[test]
    fn fifoDeletionAlwaysCarriesKindAndRootIdentity() {
        for (kind, expected) in [
            (fifoQueueKind::packets, b"pfifo\0"),
            (fifoQueueKind::bytes, b"bfifo\0"),
        ] {
            let message = fifoMessage(7, 0x12340000, kind);
            let mut bytes = vec![0; message.buffer_len()];
            message.emit(&mut bytes);
            assert_eq!(i32::from_ne_bytes(bytes[4..8].try_into().unwrap()), 7);
            assert_eq!(
                u32::from_ne_bytes(bytes[8..12].try_into().unwrap()),
                0x12340000
            );
            assert_eq!(
                u32::from_ne_bytes(bytes[12..16].try_into().unwrap()),
                u32::MAX
            );
            let attributes = NlasIterator::new(&bytes[20..])
                .map(Result::unwrap)
                .collect::<Vec<_>>();
            assert_eq!(attributes.len(), 1);
            assert_eq!(attributes[0].value(), expected);
        }
    }
}

fn priorityMessage(
    request: crate::control::queues::priorityQueueRequest,
    create: bool,
) -> TcMessage {
    let mut message = TcMessage::default();
    message.header.index = request.interfaceIndex as i32;
    message.header.handle = request.handle.into();
    message.header.parent = u32::MAX.into();
    message.attributes.push(TcAttribute::Kind("prio".into()));
    if create {
        let mut options = i32::from(request.bands).to_ne_bytes().to_vec();
        options.extend(request.priorityMap);
        message
            .attributes
            .push(TcAttribute::Other(DefaultNla::new(2, options)));
    }
    message
}
pub(crate) fn priorityChange(
    deadline: Instant,
    request: crate::control::queues::priorityQueueRequest,
    create: bool,
) -> io::Result<()> {
    let message = priorityMessage(request, create);
    super::configure::applyMessage(
        deadline,
        if create {
            RouteNetlinkMessage::NewQueueDiscipline(message)
        } else {
            RouteNetlinkMessage::DelQueueDiscipline(message)
        },
        if create { NLM_F_CREATE | NLM_F_EXCL } else { 0 },
    )
}
#[cfg(test)]
mod priorityChecks {
    use super::*;
    #[test]
    fn creationCarriesFlatOptionsAndDeletionOnlyIdentity() {
        let request = crate::control::queues::priorityQueueRequest {
            interfaceIndex: 7,
            handle: 0x12340000,
            bands: 3,
            priorityMap: [1; 16],
        };
        let create = priorityMessage(request, true);
        assert_eq!(create.header.handle, request.handle.into());
        let TcAttribute::Other(options) = &create.attributes[1] else {
            panic!("missing options");
        };
        use netlink_packet_core::Emitable;
        let mut bytes = vec![0; options.buffer_len()];
        options.emit(&mut bytes);
        assert_eq!(&bytes[4..8], &3i32.to_ne_bytes());
        assert_eq!(&bytes[8..], &[1; 16]);
        assert_eq!(priorityMessage(request, false).attributes.len(), 1);
    }
}

/// Native loss unit is a u32 fraction of `UINT32_MAX`, not a percentage: sch_netem.c's
/// CLG_RANDOM model compares `q->loss >= get_crandom()` against a full-range u32 draw, and
/// iproute2 scales with `rint(per * UINT32_MAX)`. Integer half-up rounding matches that without
/// floats; 0 stays 0 (loss disabled) and 100 becomes `UINT32_MAX` (effectively every packet).
fn netemLossRaw(percent: u8) -> u32 {
    ((percent as u64 * u32::MAX as u64 + 50) / 100) as u32
}
fn netemOptions(request: crate::control::queues::netemQueueRequest) -> Vec<u8> {
    // TCA_OPTIONS is a flat struct tc_netem_qopt (6 native u32), optionally followed by nested
    // attributes. latency/jitter/gap/duplicate are left zero: the two time fields are PSCHED
    // ticks (64 ns), not the microseconds the UAPI comment claims, so the exact nanosecond
    // TCA_NETEM_LATENCY64(10)/TCA_NETEM_JITTER64(11) attributes carry the values instead,
    // matching iproute2 since Linux 4.20.
    let mut options = Vec::with_capacity(48);
    options.extend_from_slice(&0u32.to_ne_bytes()); // latency, legacy ticks
    options.extend_from_slice(&request.limitPackets.to_ne_bytes());
    options.extend_from_slice(&netemLossRaw(request.lossPercent.unwrap_or(0)).to_ne_bytes());
    options.extend_from_slice(&0u32.to_ne_bytes()); // gap
    options.extend_from_slice(&0u32.to_ne_bytes()); // duplicate
    options.extend_from_slice(&0u32.to_ne_bytes()); // jitter, legacy ticks
    if request.delayMicros != 0 {
        let nanos = i64::from(request.delayMicros) * 1_000;
        options.extend(attribute(10, &nanos.to_ne_bytes()));
    }
    if let Some(jitter) = request.jitterMicros.filter(|jitter| *jitter != 0) {
        let nanos = i64::from(jitter) * 1_000;
        options.extend(attribute(11, &nanos.to_ne_bytes()));
    }
    options
}
fn netemMessage(request: crate::control::queues::netemQueueRequest) -> TcMessage {
    let mut message = TcMessage::default();
    message.header.index = request.interfaceIndex as i32;
    message.header.parent = u32::MAX.into();
    // No explicit handle: the kernel auto-assigns a root handle for CREATE|EXCL.
    message.attributes.push(TcAttribute::Kind("netem".into()));
    message.attributes.push(TcAttribute::Other(DefaultNla::new(
        2,
        netemOptions(request),
    )));
    message
}
pub(crate) fn createNetem(
    deadline: Instant,
    request: crate::control::queues::netemQueueRequest,
) -> io::Result<()> {
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::NewQueueDiscipline(netemMessage(request)),
        NLM_F_CREATE | NLM_F_EXCL,
    )
}
fn netemIdentityMessage(index: u32, handle: u32) -> TcMessage {
    let mut message = TcMessage::default();
    message.header.index = index as i32;
    message.header.handle = handle.into();
    message.header.parent = u32::MAX.into();
    message.attributes.push(TcAttribute::Kind("netem".into()));
    message
}
pub(crate) fn removeNetem(deadline: Instant, index: u32, handle: u32) -> io::Result<()> {
    super::configure::applyMessage(
        deadline,
        RouteNetlinkMessage::DelQueueDiscipline(netemIdentityMessage(index, handle)),
        0,
    )
}
#[cfg(test)]
mod netemChecks {
    use super::*;
    use netlink_packet_core::{Emitable, NlasIterator};

    #[test]
    fn netemOptionsUseFlatNativeStructThenNanosecondAttributes() {
        let message = netemMessage(crate::control::queues::netemQueueRequest {
            interfaceIndex: 7,
            delayMicros: 20_000,
            jitterMicros: Some(5_000),
            lossPercent: Some(10),
            limitPackets: 64,
        });
        let mut bytes = vec![0; message.buffer_len()];
        message.emit(&mut bytes);
        assert_eq!(i32::from_ne_bytes(bytes[4..8].try_into().unwrap()), 7);
        assert_eq!(u32::from_ne_bytes(bytes[8..12].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_ne_bytes(bytes[12..16].try_into().unwrap()),
            u32::MAX
        );
        let attributes = NlasIterator::new(&bytes[20..])
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(attributes.len(), 2);
        assert_eq!(attributes[0].value(), b"netem\0");
        assert_eq!(attributes[1].kind(), 2);
        let options = attributes[1].value();
        // struct tc_netem_qopt: latency, limit, loss, gap, duplicate, jitter.
        assert_eq!(&options[..4], &0u32.to_ne_bytes());
        assert_eq!(&options[4..8], &64u32.to_ne_bytes());
        assert_eq!(&options[8..12], &429_496_730u32.to_ne_bytes());
        assert_eq!(&options[12..16], &0u32.to_ne_bytes());
        assert_eq!(&options[16..20], &0u32.to_ne_bytes());
        assert_eq!(&options[20..24], &0u32.to_ne_bytes());
        let nested = NlasIterator::new(&options[24..])
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(
            nested.iter().map(|nla| nla.kind()).collect::<Vec<_>>(),
            [10, 11]
        );
        assert_eq!(nested[0].value(), 20_000_000i64.to_ne_bytes());
        assert_eq!(nested[1].value(), 5_000_000i64.to_ne_bytes());
    }

    #[test]
    fn netemOmitsUnusedOptionFieldsAndAttributes() {
        for jitter in [None, Some(0)] {
            for loss in [None, Some(0)] {
                let message = netemMessage(crate::control::queues::netemQueueRequest {
                    interfaceIndex: 7,
                    delayMicros: 0,
                    jitterMicros: jitter,
                    lossPercent: loss,
                    limitPackets: 1,
                });
                let mut bytes = vec![0; message.buffer_len()];
                message.emit(&mut bytes);
                let attributes = NlasIterator::new(&bytes[20..])
                    .map(Result::unwrap)
                    .collect::<Vec<_>>();
                // Exactly struct tc_netem_qopt; no ns attributes and no loss scaling.
                assert_eq!(attributes[1].value().len(), 24);
                assert_eq!(&attributes[1].value()[4..8], &1u32.to_ne_bytes());
                assert_eq!(&attributes[1].value()[8..12], &0u32.to_ne_bytes());
            }
        }
        // Delay without jitter still carries its ns attribute; loss 100 tops out at UINT32_MAX.
        let options = netemOptions(crate::control::queues::netemQueueRequest {
            interfaceIndex: 7,
            delayMicros: 1,
            jitterMicros: None,
            lossPercent: Some(100),
            limitPackets: u32::MAX,
        });
        assert_eq!(&options[4..8], &u32::MAX.to_ne_bytes());
        assert_eq!(&options[8..12], &u32::MAX.to_ne_bytes());
        let nested = NlasIterator::new(&options[24..])
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(nested.len(), 1);
        assert_eq!(nested[0].kind(), 10);
        assert_eq!(nested[0].value(), 1_000i64.to_ne_bytes());
        assert_eq!(netemLossRaw(0), 0);
        assert_eq!(netemLossRaw(50), 2_147_483_648);
        assert_eq!(netemLossRaw(1), 42_949_673);
        assert_eq!(netemLossRaw(100), u32::MAX);
    }

    #[test]
    fn netemDeletionCarriesExactHandleIdentityWithoutOptions() {
        let message = netemIdentityMessage(7, 0x30f00000);
        let mut bytes = vec![0; message.buffer_len()];
        message.emit(&mut bytes);
        assert_eq!(i32::from_ne_bytes(bytes[4..8].try_into().unwrap()), 7);
        assert_eq!(
            u32::from_ne_bytes(bytes[8..12].try_into().unwrap()),
            0x30f00000
        );
        assert_eq!(
            u32::from_ne_bytes(bytes[12..16].try_into().unwrap()),
            u32::MAX
        );
        let attributes = NlasIterator::new(&bytes[20..])
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        assert_eq!(attributes.len(), 1);
        assert_eq!(attributes[0].value(), b"netem\0");
    }
}
