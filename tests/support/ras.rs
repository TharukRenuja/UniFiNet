#![allow(non_snake_case)]
use super::*;
use std::time::Duration;
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}
fn row(handle: usize) -> RASCONNW {
    RASCONNW {
        hrasconn: handle as HRASCONN,
        szDeviceType: [118, 112, 110, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        guidEntry: GUID {
            data1: 1,
            data2: 2,
            data3: 3,
            data4: [4; 8],
        },
        guidCorrelationId: GUID {
            data1: 5,
            data2: 6,
            data3: 7,
            data4: [8; 8],
        },
        dwSubEntry: 9,
        dwFlags: u32::MAX,
        ..Default::default()
    }
}
#[test]
fn resizeAndNativeStateAreBoundedWithoutExportingPrivateBuffers() {
    let mut calls = 0;
    let snapshot = query(
        deadline(),
        1,
        |rows, bytes, count| {
            let size = rows[0].dwSize;
            assert_eq!(size as usize, size_of::<RASCONNW>());
            calls += 1;
            if calls == 1 {
                *bytes = size * 2;
                return ERROR_BUFFER_TOO_SMALL;
            }
            rows[0] = row(1);
            rows[1] = row(2);
            *count = 2;
            *bytes = size * 2;
            0
        },
        |handle| {
            assert_eq!(handle as usize, 1);
            let mut status = RASCONNSTATUSW {
                rasconnstate: 12345,
                rasconnsubstate: -123,
                dwError: 691,
                ..Default::default()
            };
            status.szPhoneNumber[..7].copy_from_slice(&[112, 114, 105, 118, 97, 116, 101]);
            Ok(status)
        },
    )
    .unwrap();
    assert_eq!(calls, 2);
    assert!(snapshot.truncated);
    assert_eq!(snapshot.connections.len(), 1);
    let record = &snapshot.connections[0];
    assert_eq!(record.nativeDeviceType.as_deref(), Some("vpn"));
    assert_eq!(record.nativeState, 12345);
    assert_eq!(record.nativeSubstate, -123);
    assert_eq!(record.nativeConnectionError, 691);
    assert_eq!(record.nativeSubEntry, 9);
    assert_eq!(record.nativeFlags, u32::MAX);
    assert_eq!(
        record.nativeEntryGuid.as_deref(),
        Some("00000001-0002-0003-0404-040404040404")
    );
    assert!(record.nativeCorrelationId.is_some());
    let debug = format!("{snapshot:?}");
    assert!(!debug.contains("00000001"));
    assert!(!debug.contains("private"));
    assert!(!debug.contains("vpn"));
}
#[test]
fn outputZeroAndEmptyDoNotQueryNativeStatus() {
    let snapshot = query(
        deadline(),
        0,
        |rows, _, count| {
            rows[0] = row(1);
            *count = 1;
            0
        },
        |_| panic!("status should not be read"),
    )
    .unwrap();
    assert!(snapshot.connections.is_empty());
    assert!(snapshot.truncated);
    let snapshot = query(
        deadline(),
        1,
        |_, bytes, count| {
            *bytes = 0;
            *count = 0;
            0
        },
        |_| panic!("status should not be read"),
    )
    .unwrap();
    assert!(snapshot.connections.is_empty());
    assert!(!snapshot.truncated);
}
#[test]
fn malformedCountsHandlesAndGrowthFailInsteadOfReturningEmpty() {
    for mode in 0..5 {
        let error = enumerate(deadline(), |_, bytes, count| match mode {
            0 => {
                *count = 2;
                0
            }
            1 => {
                *bytes += 1;
                0
            }
            2 => {
                *count = 1;
                *bytes = 0;
                0
            }
            3 => {
                *count = 1;
                0
            }
            _ => {
                *bytes = (size_of::<RASCONNW>() * 4097) as u32;
                ERROR_BUFFER_TOO_SMALL
            }
        })
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
    assert_eq!(
        enumerate(deadline(), |_, _, _| ERROR_BUFFER_TOO_SMALL)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let mut calls = 0;
    assert_eq!(
        enumerate(deadline(), |_, bytes, _| {
            calls += 1;
            *bytes += size_of::<RASCONNW>() as u32;
            ERROR_BUFFER_TOO_SMALL
        })
        .err()
        .unwrap()
        .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(calls, 3);
    let mut first = true;
    assert_eq!(
        enumerate(deadline(), |rows, bytes, count| {
            if first {
                first = false;
                *bytes *= 2;
                return ERROR_BUFFER_TOO_SMALL;
            }
            rows[0] = row(1);
            rows[1] = row(1);
            *count = 2;
            0
        })
        .err()
        .unwrap()
        .kind(),
        io::ErrorKind::InvalidData
    );
}
#[test]
fn nativeApiFailureIsDistinctFromConnectionErrorAndLateWait() {
    assert_eq!(
        enumerate(deadline(), |_, _, _| 5)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(5)
    );
    let error = query(
        deadline(),
        1,
        |rows, _, count| {
            rows[0] = row(1);
            *count = 1;
            0
        },
        |_| Err(io::Error::from_raw_os_error(6)),
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(6));
    assert_eq!(
        enumerate(Instant::now(), |_, _, _| panic!(
            "expired budget reached native call"
        ))
        .err()
        .unwrap()
        .kind(),
        io::ErrorKind::TimedOut
    );
}
#[test]
fn boundedDeviceTypeAndMissingGuidStayExplicit() {
    assert_eq!(deviceType([0; 17]).unwrap(), None);
    assert_eq!(guid(GUID::default()), None);
    assert!(deviceType([1; 17]).is_err());
    let mut bad = [0; 17];
    bad[0] = 0xd800;
    assert!(deviceType(bad).is_err());
    bad[0] = 10;
    assert!(deviceType(bad).is_err());
}
#[cfg(windows)]
#[test]
#[ignore = "explicit read-only Windows RAS inventory; no dial/hang-up/session close"]
fn nativeRasInventory() {
    let snapshot =
        crate::system::vpn::listWindowsRasConnections(Duration::from_secs(5), 128).unwrap();
    assert!(snapshot.connections.len() <= 128);
    for record in &snapshot.connections {
        assert!(
            record
                .nativeDeviceType
                .as_ref()
                .is_none_or(|value| value.encode_utf16().count() <= 16)
        );
    }
    println!(
        "native RAS records={} truncated={}",
        snapshot.connections.len(),
        snapshot.truncated
    );
}

#[cfg(feature = "vpnControl")]
fn target() -> crate::control::vpn::windowsRasVpnTarget {
    let row = row(1);
    crate::control::vpn::windowsRasVpnTarget {
        nativeEntryGuid: guid(row.guidEntry).unwrap(),
        nativeCorrelationId: guid(row.guidCorrelationId).unwrap(),
    }
}
#[cfg(feature = "vpnControl")]
#[test]
fn disconnectSelectionAndCompletionNeverGuessOrRetry() {
    use std::cell::Cell;
    let target = target();
    assert_eq!(selected(&[row(1)], &target).unwrap() as usize, 1);
    assert!(selected(&[], &target).is_err());
    assert!(selected(&[row(1), row(2)], &target).is_err());
    let mut nonVpn = row(1);
    nonVpn.szDeviceType[0] = b'x' as u16;
    assert!(selected(&[nonVpn], &target).is_err());
    let mut wrong = row(1);
    wrong.guidCorrelationId.data1 += 1;
    assert!(selected(&[wrong], &target).is_err());
    let hangups = Cell::new(0);
    let (mut pending, late) = disconnectWith(
        deadline(),
        &target,
        |rows, bytes, count| {
            rows[0] = row(1);
            *bytes = size_of::<RASCONNW>() as u32;
            *count = 1;
            0
        },
        |_| 0,
        |handle| {
            assert_eq!(handle as usize, 1);
            hangups.set(hangups.get() + 1);
            0
        },
    )
    .unwrap();
    assert!(!late);
    assert!(!pending.pollWith(deadline(), |_| 0).unwrap());
    assert_eq!(
        pending
            .pollWith(deadline(), |_| 5)
            .unwrap_err()
            .raw_os_error(),
        Some(5)
    );
    assert!(pending.pollWith(deadline(), |_| 6).unwrap());
    assert!(
        pending
            .pollWith(deadline(), |_| panic!(
                "Completed handle must never be queried again"
            ))
            .unwrap()
    );
    assert_eq!(hangups.get(), 1);
}
#[cfg(feature = "vpnControl")]
#[test]
fn changedRasHandleAndNativeErrorsRetainSubmissionPhase() {
    use crate::control::networkChangeError;
    let mut enumerations = 0;
    let error = disconnectWith(
        deadline(),
        &target(),
        |rows, bytes, count| {
            enumerations += 1;
            rows[0] = row(enumerations);
            *bytes = size_of::<RASCONNW>() as u32;
            *count = 1;
            0
        },
        |_| 0,
        |_| panic!("Changed target must not be submitted"),
    )
    .err()
    .unwrap();
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<networkChangeError>()
        .unwrap();
    assert!(!detail.submissionAttempted);
    let error = disconnectWith(
        deadline(),
        &target(),
        |rows, bytes, count| {
            rows[0] = row(1);
            *bytes = size_of::<RASCONNW>() as u32;
            *count = 1;
            0
        },
        |_| 0,
        |_| 5,
    )
    .err()
    .unwrap();
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<networkChangeError>()
        .unwrap();
    assert!(detail.submissionAttempted);
    assert!(!detail.nativeAcknowledged);
    assert_eq!(detail.nativeOsError, Some(5));
}
#[cfg(feature = "vpnControl")]
#[test]
fn lateHangupAcknowledgementKeepsCleanupReachable() {
    let end = Instant::now() + Duration::from_secs(1);
    let (mut pending, late) = disconnectWith(
        end,
        &target(),
        |rows, bytes, count| {
            rows[0] = row(1);
            *bytes = size_of::<RASCONNW>() as u32;
            *count = 1;
            0
        },
        |_| 0,
        |_| {
            std::thread::sleep(
                end.saturating_duration_since(Instant::now()) + Duration::from_millis(1),
            );
            0
        },
    )
    .unwrap();
    assert!(late);
    assert!(!pending.complete);
    assert!(pending.pollWith(deadline(), |_| 6).unwrap());
}
