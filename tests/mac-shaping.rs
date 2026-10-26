#![cfg(feature = "queueControl")]
#![allow(non_snake_case)]
use std::{io::ErrorKind, time::Duration};
use unifinet::control::queues::{configureMacosPipe, macosPipeRequest, removeMacosPipe};
fn request() -> macosPipeRequest {
    macosPipeRequest {
        pipeId: 1,
        rateBitsPerSecond: 1000,
        delayMillis: 0,
    }
}
#[test]
fn rejectsInvalidInputsBeforeNativeDispatch() {
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            configureMacosPipe(timeout, request()).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            removeMacosPipe(timeout, 1).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    for request in [
        macosPipeRequest {
            pipeId: 0,
            ..request()
        },
        macosPipeRequest {
            rateBitsPerSecond: 0,
            ..request()
        },
        macosPipeRequest {
            rateBitsPerSecond: i32::MAX as u32 + 1,
            ..request()
        },
        macosPipeRequest {
            delayMillis: 60001,
            ..request()
        },
    ] {
        assert_eq!(
            configureMacosPipe(Duration::from_secs(1), request)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        removeMacosPipe(Duration::from_secs(1), 0)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}
#[test]
#[cfg(not(target_os = "macos"))]
fn unsupportedCannotInvokeSystemCommands() {
    assert_eq!(
        configureMacosPipe(Duration::from_secs(1), request())
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        removeMacosPipe(Duration::from_secs(1), 1)
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
}
