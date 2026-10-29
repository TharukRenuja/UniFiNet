//! Bounded report wire format; no authentication, encryption or normalized byte accounting.
#![allow(non_snake_case)]
use super::{
    macosAuditProcess, macosFlowProcesses, macosFlowReport, macosReportPage, maxMacosReportBytes,
    maxMacosReportRecords,
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
};
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid report wire record")
}
fn invalidModel() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "Invalid report page")
}
fn validate(report: &macosFlowReport) -> io::Result<()> {
    if report
        .appIdentifier
        .as_ref()
        .is_some_and(|value| value.len() > 3072)
        || report.flowId.as_ref().is_some_and(|value| {
            value.len() != 36
                || !value.bytes().enumerate().all(|(index, byte)| {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        byte == b'-'
                    } else {
                        byte.is_ascii_hexdigit()
                    }
                })
        })
        || (report.nativeByteCounts.is_some() && !matches!(report.event, 3 | 4))
        || report.processes.as_ref().is_some_and(|value| {
            [&value.sourceApp, &value.sourceProcess]
                .into_iter()
                .flatten()
                .any(|process| process.processId == 0 || process.processId > i32::MAX as u32)
        })
    {
        return Err(invalidModel());
    }
    Ok(())
}
fn text(bytes: &mut Vec<u8>, value: Option<&str>) {
    bytes.extend_from_slice(
        &value
            .map_or(u16::MAX, |value| value.len() as u16)
            .to_be_bytes(),
    );
    if let Some(value) = value {
        bytes.extend_from_slice(value.as_bytes());
    }
}
fn endpoint(bytes: &mut Vec<u8>, value: Option<SocketAddr>) {
    let mut record = [0u8; 27];
    if let Some(value) = value {
        match value.ip() {
            IpAddr::V4(address) => {
                record[0] = 4;
                record[1..5].copy_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                record[0] = 6;
                record[1..17].copy_from_slice(&address.octets());
            }
        }
        record[17..19].copy_from_slice(&value.port().to_be_bytes());
        if let SocketAddr::V6(value) = value {
            record[19..23].copy_from_slice(&value.scope_id().to_be_bytes());
            record[23..27].copy_from_slice(&value.flowinfo().to_be_bytes());
        }
    }
    bytes.extend_from_slice(&record);
}
struct reader<'bytes>(&'bytes [u8]);
impl reader<'_> {
    #[allow(non_upper_case_globals)]
    fn take<const count: usize>(&mut self) -> io::Result<[u8; count]> {
        let value = self
            .0
            .get(..count)
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?;
        self.0 = &self.0[count..];
        Ok(value)
    }
    fn text(&mut self, maxBytes: usize) -> io::Result<Option<String>> {
        let size = u16::from_be_bytes(self.take()?);
        if size == u16::MAX {
            return Ok(None);
        }
        let size = usize::from(size);
        if size > maxBytes {
            return Err(invalid());
        }
        let value = std::str::from_utf8(self.0.get(..size).ok_or_else(invalid)?)
            .map_err(|_| invalid())?
            .to_owned();
        self.0 = &self.0[size..];
        Ok(Some(value))
    }
    fn endpoint(&mut self) -> io::Result<Option<SocketAddr>> {
        let record: [u8; 27] = self.take()?;
        if record[0] == 0 {
            return if record == [0; 27] {
                Ok(None)
            } else {
                Err(invalid())
            };
        }
        let port = u16::from_be_bytes([record[17], record[18]]);
        let scope = u32::from_be_bytes(record[19..23].try_into().map_err(|_| invalid())?);
        let flow = u32::from_be_bytes(record[23..27].try_into().map_err(|_| invalid())?);
        match record[0] {
            4 if record[5..17] == [0; 12] && scope == 0 && flow == 0 => Ok(Some(SocketAddr::new(
                Ipv4Addr::new(record[1], record[2], record[3], record[4]).into(),
                port,
            ))),
            6 => Ok(Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(<[u8; 16]>::try_from(&record[1..17]).map_err(|_| invalid())?),
                port,
                flow,
                scope,
            )))),
            _ => Err(invalid()),
        }
    }
}
fn optional<value: Default + PartialEq>(present: bool, data: value) -> io::Result<Option<value>> {
    if present {
        Ok(Some(data))
    } else if data == value::default() {
        Ok(None)
    } else {
        Err(invalid())
    }
}
impl macosReportPage {
    /// Encodes a bounded plaintext record, preserving raw native evidence without I/O or sums.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.grantRevision == 0 || self.reports.len() > maxMacosReportRecords {
            return Err(invalidModel());
        }
        let version = if self.reports.iter().any(|report| report.processes.is_some()) {
            2
        } else {
            1
        };
        let mut size = 32 + self.reports.len() * (111 + if version == 2 { 17 } else { 0 });
        for report in &self.reports {
            validate(report)?;
            size += report.flowId.as_ref().map_or(0, String::len)
                + report.appIdentifier.as_ref().map_or(0, String::len);
        }
        if size > maxMacosReportBytes {
            return Err(invalidModel());
        }
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(b"UNFR");
        bytes.push(version);
        bytes.push(u8::from(self.nativeReportsLost.is_some()));
        bytes.extend_from_slice(&(self.reports.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.grantRevision.to_be_bytes());
        bytes.extend_from_slice(&self.droppedReports.to_be_bytes());
        bytes.extend_from_slice(&self.nativeReportsLost.unwrap_or(0).to_be_bytes());
        for report in &self.reports {
            bytes.extend_from_slice(
                &i64::try_from(report.event)
                    .map_err(|_| invalidModel())?
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(
                &i64::try_from(report.action)
                    .map_err(|_| invalidModel())?
                    .to_be_bytes(),
            );
            let flags = u8::from(report.direction.is_some())
                | (u8::from(report.socketFamily.is_some()) << 1)
                | (u8::from(report.socketType.is_some()) << 2)
                | (u8::from(report.socketProtocol.is_some()) << 3)
                | (u8::from(report.nativeByteCounts.is_some()) << 4);
            bytes.push(flags);
            bytes.extend_from_slice(
                &i64::try_from(report.direction.unwrap_or(0))
                    .map_err(|_| invalidModel())?
                    .to_be_bytes(),
            );
            for value in [
                report.socketFamily,
                report.socketType,
                report.socketProtocol,
            ] {
                bytes.extend_from_slice(&value.unwrap_or(0).to_be_bytes());
            }
            let (inbound, outbound) = report.nativeByteCounts.unwrap_or((0, 0));
            bytes.extend_from_slice(&inbound.to_be_bytes());
            bytes.extend_from_slice(&outbound.to_be_bytes());
            endpoint(&mut bytes, report.localEndpoint);
            endpoint(&mut bytes, report.remoteEndpoint);
            text(&mut bytes, report.flowId.as_deref());
            text(&mut bytes, report.appIdentifier.as_deref());
            if version == 2 {
                let app = report
                    .processes
                    .as_ref()
                    .and_then(|value| value.sourceApp.as_ref());
                let process = report
                    .processes
                    .as_ref()
                    .and_then(|value| value.sourceProcess.as_ref());
                bytes.push(
                    u8::from(report.processes.is_some())
                        | (u8::from(app.is_some()) << 1)
                        | (u8::from(process.is_some()) << 2),
                );
                for evidence in [app, process] {
                    bytes.extend_from_slice(
                        &evidence.map_or(0, |value| value.processId).to_be_bytes(),
                    );
                    bytes.extend_from_slice(
                        &evidence
                            .map_or(0, |value| value.processVersion)
                            .to_be_bytes(),
                    );
                }
            }
        }
        Ok(bytes)
    }
    /// Strict bounded parse. Unknown native codes remain raw; unknown versions/tags are rejected.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 32 || bytes.len() > maxMacosReportBytes {
            return Err(invalid());
        }
        let mut input = reader(bytes);
        if input.take::<4>()? != *b"UNFR" {
            return Err(invalid());
        }
        let version = input.take::<1>()?[0];
        if ![1, 2].contains(&version) {
            return Err(invalid());
        }
        let flags = input.take::<1>()?[0];
        if flags > 1 {
            return Err(invalid());
        }
        let count = usize::from(u16::from_be_bytes(input.take()?));
        if count > maxMacosReportRecords
            || count * (111 + if version == 2 { 17 } else { 0 }) > input.0.len().saturating_sub(24)
        {
            return Err(invalid());
        }
        let grantRevision = u64::from_be_bytes(input.take()?);
        if grantRevision == 0 {
            return Err(invalid());
        }
        let droppedReports = u64::from_be_bytes(input.take()?);
        let nativeReportsLost = optional(flags == 1, u64::from_be_bytes(input.take()?))?;
        let mut reports = Vec::with_capacity(count);
        for _ in 0..count {
            let event =
                isize::try_from(i64::from_be_bytes(input.take()?)).map_err(|_| invalid())?;
            let action =
                isize::try_from(i64::from_be_bytes(input.take()?)).map_err(|_| invalid())?;
            let flags = input.take::<1>()?[0];
            if flags & !31 != 0 {
                return Err(invalid());
            }
            let direction = optional(flags & 1 != 0, i64::from_be_bytes(input.take()?))?
                .map(isize::try_from)
                .transpose()
                .map_err(|_| invalid())?;
            let socketFamily = optional(flags & 2 != 0, i32::from_be_bytes(input.take()?))?;
            let socketType = optional(flags & 4 != 0, i32::from_be_bytes(input.take()?))?;
            let socketProtocol = optional(flags & 8 != 0, i32::from_be_bytes(input.take()?))?;
            let nativeByteCounts = optional(
                flags & 16 != 0,
                (
                    u64::from_be_bytes(input.take()?),
                    u64::from_be_bytes(input.take()?),
                ),
            )?;
            let localEndpoint = input.endpoint()?;
            let remoteEndpoint = input.endpoint()?;
            let flowId = input.text(36)?;
            let appIdentifier = input.text(3072)?;
            let processes = if version == 2 {
                let flags = input.take::<1>()?[0];
                if flags & !7 != 0 || (flags & 1 == 0 && flags != 0) {
                    return Err(invalid());
                }
                let mut role = |present| -> io::Result<Option<macosAuditProcess>> {
                    let processId = u32::from_be_bytes(input.take()?);
                    let processVersion = i32::from_be_bytes(input.take()?);
                    optional(present, (processId, processVersion)).map(|value| {
                        value.map(|(processId, processVersion)| macosAuditProcess {
                            processId,
                            processVersion,
                        })
                    })
                };
                let value = macosFlowProcesses {
                    sourceApp: role(flags & 2 != 0)?,
                    sourceProcess: role(flags & 4 != 0)?,
                };
                (flags & 1 != 0).then_some(value)
            } else {
                None
            };
            let report = macosFlowReport {
                processes,
                event,
                action,
                direction,
                socketFamily,
                socketType,
                socketProtocol,
                nativeByteCounts,
                localEndpoint,
                remoteEndpoint,
                flowId,
                appIdentifier,
            };
            validate(&report).map_err(|_| invalid())?;
            reports.push(report);
        }
        if !input.0.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            grantRevision,
            droppedReports,
            nativeReportsLost,
            reports,
        })
    }
}
#[cfg(test)]
mod checks {
    use super::super::{macosFlowReport, macosReportPage};
    fn page() -> macosReportPage {
        macosReportPage {
            grantRevision: u64::MAX,
            droppedReports: u64::MAX,
            nativeReportsLost: Some(0),
            reports: vec![macosFlowReport {
                processes: None,
                event: 3,
                action: -91,
                flowId: Some("01234567-89AB-CDEF-0123-456789ABCDEF".into()),
                appIdentifier: Some("应用".into()),
                direction: Some(-7),
                socketFamily: Some(-90),
                socketType: Some(0),
                socketProtocol: None,
                localEndpoint: Some("127.0.0.1:0".parse().unwrap()),
                remoteEndpoint: Some(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                    "fe80::1".parse().unwrap(),
                    443,
                    9,
                    7,
                ))),
                nativeByteCounts: Some((0, u64::MAX)),
            }],
        }
    }
    #[test]
    fn wireRoundTripPreservesRawAndUnknownEvidence() {
        let source = page();
        let bytes = source.encode().unwrap();
        let decoded = macosReportPage::decode(&bytes).unwrap();
        assert_eq!(decoded.encode().unwrap(), bytes);
        assert_eq!(decoded.reports[0].nativeByteCounts, Some((0, u64::MAX)));
        assert_eq!(
            decoded.reports[0].remoteEndpoint,
            source.reports[0].remoteEndpoint
        );
        assert_eq!(decoded.reports[0].direction, Some(-7));
        assert_eq!(decoded.reports[0].socketProtocol, None);
        assert_eq!(decoded.nativeReportsLost, Some(0));
        let mut absent = page();
        absent.nativeReportsLost = None;
        absent.reports[0].event = 1234;
        absent.reports[0].nativeByteCounts = None;
        absent.reports[0].appIdentifier = Some(String::new());
        absent.reports[0].flowId = None;
        let result = macosReportPage::decode(&absent.encode().unwrap()).unwrap();
        assert_eq!(result.reports[0].appIdentifier.as_deref(), Some(""));
        assert_eq!(result.reports[0].flowId, None);
        assert_eq!(result.reports[0].nativeByteCounts, None);
        assert_eq!(result.nativeReportsLost, None);
    }
    #[test]
    fn malformedWireCannotProduceAPartialPage() {
        let bytes = page().encode().unwrap();
        for end in 0..bytes.len() {
            assert!(macosReportPage::decode(&bytes[..end]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(macosReportPage::decode(&trailing).is_err());
        for (offset, value) in [(0, 0), (4, 2), (5, 2), (48, 128), (39, 1), (179, 255)] {
            let mut changed = bytes.clone();
            changed[offset] = value;
            assert!(
                macosReportPage::decode(&changed).is_err(),
                "accepted mutation at {offset}"
            );
        }
        for (offset, value) in [(6, 1), (68, 1), (90, 1)] {
            let mut changed = bytes.clone();
            changed[offset] = value;
            assert!(macosReportPage::decode(&changed).is_err());
        }
        let mut absentPadding = bytes.clone();
        absentPadding[48] &= !1;
        assert!(macosReportPage::decode(&absentPadding).is_err());
        let mut badLoss = bytes.clone();
        badLoss[5] = 0;
        badLoss[31] = 1;
        assert!(macosReportPage::decode(&badLoss).is_err());
        let mut zeroRevision = bytes.clone();
        zeroRevision[8..16].fill(0);
        assert!(macosReportPage::decode(&zeroRevision).is_err());
        assert!(macosReportPage::decode(&vec![0; 1_048_577]).is_err());
    }
    #[test]
    fn encoderEnforcesPublicModelBounds() {
        let mut source = page();
        source.reports[0].appIdentifier = Some("x".repeat(3072));
        source.reports = vec![source.reports[0].clone(); 256];
        let maximum = source.encode().unwrap();
        assert_eq!(maximum.len(), 824096);
        assert_eq!(
            macosReportPage::decode(&maximum).unwrap().reports.len(),
            256
        );
        source.reports.push(source.reports[0].clone());
        assert!(source.encode().is_err());
        source.reports.truncate(1);
        source.reports[0].appIdentifier = Some("x".repeat(3073));
        assert!(source.encode().is_err());
        source.reports[0].appIdentifier = None;
        source.reports[0].event = 77;
        assert!(source.encode().is_err());
        source.reports[0].nativeByteCounts = None;
        source.reports[0].flowId = Some("x".repeat(36));
        assert!(source.encode().is_err());
        source.reports.clear();
        assert_eq!(
            macosReportPage::decode(&source.encode().unwrap())
                .unwrap()
                .reports
                .len(),
            0
        );
        source.grantRevision = 0;
        assert!(source.encode().is_err());
    }
    #[test]
    fn processWireKeepsRolesUnknownsLegacyAndBounds() {
        use super::super::{macosAuditProcess, macosFlowProcesses, maxMacosReportBytes};
        let legacy = page().encode().unwrap();
        assert_eq!(legacy[4], 1);
        assert!(
            macosReportPage::decode(&legacy).unwrap().reports[0]
                .processes
                .is_none()
        );
        let app = macosAuditProcess {
            processId: 42,
            processVersion: -17,
        };
        let creator = macosAuditProcess {
            processId: 43,
            processVersion: 19,
        };
        for roles in [
            (None, None),
            (Some(app.clone()), None),
            (None, Some(creator.clone())),
            (Some(app.clone()), Some(creator.clone())),
        ] {
            let mut source = page();
            let evidence = macosFlowProcesses {
                sourceApp: roles.0,
                sourceProcess: roles.1,
            };
            source.reports[0].processes = Some(evidence.clone());
            source.reports.push(page().reports.remove(0));
            let bytes = source.encode().unwrap();
            assert_eq!(bytes[4], 2);
            let decoded = macosReportPage::decode(&bytes).unwrap();
            assert_eq!(decoded.reports[0].processes, Some(evidence));
            assert!(decoded.reports[1].processes.is_none());
            assert_eq!(decoded.encode().unwrap(), bytes);
            for end in 0..bytes.len() {
                assert!(macosReportPage::decode(&bytes[..end]).is_err());
            }
        }
        let mut source = page();
        source.reports[0].processes = Some(macosFlowProcesses {
            sourceApp: Some(app),
            sourceProcess: Some(creator),
        });
        let bytes = source.encode().unwrap();
        let offset = bytes.len() - 17;
        for flag in [0, 2, 4, 8, 255] {
            let mut bad = bytes.clone();
            bad[offset] = flag;
            assert!(macosReportPage::decode(&bad).is_err());
        }
        let mut bad = bytes.clone();
        bad[offset + 1..offset + 5].fill(0);
        assert!(macosReportPage::decode(&bad).is_err());
        for pid in [0, u32::MAX] {
            source.reports[0]
                .processes
                .as_mut()
                .unwrap()
                .sourceApp
                .as_mut()
                .unwrap()
                .processId = pid;
            assert!(source.encode().is_err());
        }
        source.reports[0]
            .processes
            .as_mut()
            .unwrap()
            .sourceApp
            .as_mut()
            .unwrap()
            .processId = 42;
        source.reports[0].appIdentifier = Some("x".repeat(3072));
        source.reports = vec![source.reports[0].clone(); 256];
        let maximum = source.encode().unwrap();
        assert_eq!(maximum.len(), maxMacosReportBytes);
        assert_eq!(
            macosReportPage::decode(&maximum).unwrap().reports.len(),
            256
        );
    }
}
