//! Bounded CoreWLAN hint delivery; no inferred connected state.
#![allow(non_snake_case, non_camel_case_types)]
use crate::control::wifi::{
    macosConnectionEvent, macosConnectionObservation, macosConnectionObservationError,
};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender},
    },
    time::Instant,
};
struct eventState {
    target: String,
    sender: SyncSender<Result<macosConnectionEvent, ()>>,
    lost: AtomicBool,
}
impl eventState {
    fn new(target: &str) -> (Self, Receiver<Result<macosConnectionEvent, ()>>) {
        let (sender, receiver) = std::sync::mpsc::sync_channel(8);
        (
            Self {
                target: target.into(),
                sender,
                lost: AtomicBool::new(false),
            },
            receiver,
        )
    }
    fn receive(&self, name: io::Result<String>, event: macosConnectionEvent) {
        match name {
            Ok(name) if name == self.target => self.send(Ok(event)),
            Ok(_) => (),
            Err(_) => self.send(Err(())),
        }
    }
    fn send(&self, event: Result<macosConnectionEvent, ()>) {
        if self.sender.try_send(event).is_err() {
            self.lost.store(true, Ordering::Release);
        }
    }
    fn lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }
}
fn wait(
    receiver: &Receiver<Result<macosConnectionEvent, ()>>,
    state: &eventState,
    deadline: Instant,
    events: &mut Vec<macosConnectionEvent>,
) -> io::Result<()> {
    loop {
        if state.lost() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CoreWLAN notifications lost",
            ));
        }
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
        else {
            return Ok(());
        };
        let event = match receiver.recv_timeout(remaining) {
            Ok(event) => event,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if state.lost() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "CoreWLAN notifications lost",
                    ));
                }
                return Ok(());
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "CoreWLAN event channel closed",
                ));
            }
        };
        if state.lost() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CoreWLAN notifications lost",
            ));
        }
        let event = event
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Malformed CoreWLAN event"))?;
        if events.len() >= 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CoreWLAN event limit reached",
            ));
        }
        events.push(event);
        if matches!(
            event,
            macosConnectionEvent::subsystemInterrupted | macosConnectionEvent::subsystemInvalidated
        ) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "CoreWLAN subsystem unavailable",
            ));
        }
    }
}
fn finish(
    result: io::Result<()>,
    detail: macosConnectionObservationError,
) -> io::Result<macosConnectionObservation> {
    let result = result.and_then(|()| {
        if detail.notificationLoss {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CoreWLAN notifications lost",
            ))
        } else if detail.cleanupNativeCode.is_some() {
            Err(io::Error::other("CoreWLAN monitoring cleanup failed"))
        } else {
            Ok(())
        }
    });
    match result {
        Ok(()) => Ok(detail.partial),
        Err(error) => Err(io::Error::new(error.kind(), detail)),
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::super::{copyUnits, decodeName, interfaceCount, powerState};
    use super::*;
    use crate::{control::wifi::macosConnectionSnapshot, system::timeout::remaining};
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::{AnyThread, DefinedClass, define_class, msg_send};
    use objc2_core_wlan::{CWEventDelegate, CWEventType, CWWiFiClient};
    use objc2_foundation::{NSError, NSObject, NSObjectProtocol, NSString};
    define_class!(
        #[unsafe(super = NSObject)]
        #[name = "unifinetConnectionDelegate"]
        #[ivars = eventState]
        struct connectionDelegate;
        unsafe impl NSObjectProtocol for connectionDelegate {}
        unsafe impl CWEventDelegate for connectionDelegate {
            #[unsafe(method(linkDidChangeForWiFiInterfaceWithName:))]
            fn linkChanged(&self, name: &NSString) {
                self.receive(name, macosConnectionEvent::linkChanged);
            }
            #[unsafe(method(powerStateDidChangeForWiFiInterfaceWithName:))]
            fn powerChanged(&self, name: &NSString) {
                self.receive(name, macosConnectionEvent::powerChanged);
            }
            #[unsafe(method(clientConnectionInterrupted))]
            fn interrupted(&self) {
                self.ivars()
                    .send(Ok(macosConnectionEvent::subsystemInterrupted));
            }
            #[unsafe(method(clientConnectionInvalidated))]
            fn invalidated(&self) {
                self.ivars()
                    .send(Ok(macosConnectionEvent::subsystemInvalidated));
            }
        }
    );
    impl connectionDelegate {
        fn receive(&self, name: &NSString, event: macosConnectionEvent) {
            self.ivars().receive(
                copyUnits(name, 255).and_then(|units| decodeName(&units)),
                event,
            );
        }
    }
    fn nativeError(error: &NSError) -> (Option<String>, Option<i64>) {
        let domain = copyUnits(&error.domain(), 256)
            .ok()
            .and_then(|units| String::from_utf16(&units).ok())
            .filter(|value| {
                !value.is_empty()
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            });
        (domain, Some(error.code() as i64))
    }
    struct registration {
        client: Retained<CWWiFiClient>,
        delegate: Retained<connectionDelegate>,
        attempted: bool,
        cleaned: bool,
    }
    impl registration {
        fn cleanup(&mut self) -> Option<Retained<NSError>> {
            if self.cleaned {
                return None;
            }
            self.cleaned = true;
            let error = if self.attempted {
                unsafe { self.client.stopMonitoringAllEventsAndReturnError() }.err()
            } else {
                None
            };
            // Weak Objective-C delegate ownership permits clearing while native references finish.
            unsafe {
                self.client.setDelegate(None);
            }
            error
        }
    }
    impl Drop for registration {
        fn drop(&mut self) {
            let _ = self.cleanup();
        }
    }
    pub(crate) fn read(deadline: Instant, name: &str) -> io::Result<macosConnectionObservation> {
        let mut detail = macosConnectionObservationError {
            partial: macosConnectionObservation::default(),
            nativeDomain: None,
            nativeCode: None,
            notificationLoss: false,
            cleanupNativeDomain: None,
            cleanupNativeCode: None,
        };
        let result = autoreleasepool(|_| {
            remaining(deadline)?;
            // Own client avoids replacing the process-wide shared client's delegate/subscriptions.
            let client = unsafe { CWWiFiClient::init(CWWiFiClient::alloc()) };
            let (state, receiver) = eventState::new(name);
            let this = connectionDelegate::alloc().set_ivars(state);
            let delegate: Retained<connectionDelegate> = unsafe { msg_send![super(this), init] };
            let mut registration = registration {
                client,
                delegate,
                attempted: false,
                cleaned: false,
            };
            unsafe {
                registration
                    .client
                    .setDelegate(Some(&registration.delegate));
            }
            let operation = (|| {
                for event in [CWEventType::LinkDidChange, CWEventType::PowerDidChange] {
                    remaining(deadline)?;
                    registration.attempted = true;
                    unsafe {
                        registration
                            .client
                            .startMonitoringEventWithType_error(event)
                    }
                    .map_err(|error| {
                        (detail.nativeDomain, detail.nativeCode) = nativeError(&error);
                        io::Error::other("CoreWLAN event registration failed")
                    })?;
                }
                detail.partial.baselineOrderingUncertain = true;
                remaining(deadline)?;
                let interfaces = unsafe { registration.client.interfaces() }
                    .ok_or_else(|| io::Error::other("CoreWLAN interfaces unavailable"))?;
                let count = interfaceCount(interfaces.count())?;
                let mut selected = None;
                for index in 0..count {
                    remaining(deadline)?;
                    let interface = interfaces.objectAtIndex(index);
                    let nativeName = unsafe { interface.interfaceName() }
                        .ok_or_else(|| io::Error::other("CoreWLAN interface name unavailable"))?;
                    if decodeName(&copyUnits(&nativeName, 255)?)? != name {
                        continue;
                    }
                    if selected.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Ambiguous CoreWLAN interface",
                        ));
                    }
                    selected = Some(interface);
                }
                let interface = selected.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "CoreWLAN interface unavailable")
                })?;
                let snapshot = macosConnectionSnapshot {
                    power: powerState(unsafe { interface.powerOn() }),
                    reportedServiceActive: unsafe { interface.serviceActive() },
                    nativeMode: unsafe { interface.interfaceMode() }.0 as i64,
                };
                remaining(deadline)?;
                detail.partial.baseline = Some(snapshot);
                wait(
                    &receiver,
                    registration.delegate.ivars(),
                    deadline,
                    &mut detail.partial.events,
                )
            })();
            if let Some(error) = registration.cleanup() {
                (detail.cleanupNativeDomain, detail.cleanupNativeCode) = nativeError(&error);
            }
            detail.notificationLoss = registration.delegate.ivars().lost();
            operation
        });
        finish(result, detail)
    }
}
#[cfg(target_os = "macos")]
pub(crate) use native::read;

#[cfg(test)]
mod checks {
    use super::*;
    use std::time::Duration;
    fn detail() -> macosConnectionObservationError {
        macosConnectionObservationError {
            partial: macosConnectionObservation::default(),
            nativeDomain: None,
            nativeCode: None,
            notificationLoss: false,
            cleanupNativeDomain: None,
            cleanupNativeCode: None,
        }
    }
    #[test]
    fn onlySelectedInterfaceHintsAndExplicitSubsystemLoss() {
        for terminal in [
            macosConnectionEvent::subsystemInterrupted,
            macosConnectionEvent::subsystemInvalidated,
        ] {
            let (state, receiver) = eventState::new("en0");
            state.receive(Ok("en1".into()), macosConnectionEvent::linkChanged);
            assert!(receiver.try_recv().is_err());
            state.receive(Ok("en0".into()), macosConnectionEvent::linkChanged);
            state.receive(Ok("en0".into()), macosConnectionEvent::powerChanged);
            state.send(Ok(terminal));
            let mut events = Vec::new();
            assert_eq!(
                wait(
                    &receiver,
                    &state,
                    Instant::now() + Duration::from_secs(1),
                    &mut events
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::NotConnected
            );
            assert_eq!(
                events,
                vec![
                    macosConnectionEvent::linkChanged,
                    macosConnectionEvent::powerChanged,
                    terminal
                ]
            );
        }
    }
    #[test]
    fn malformedOverflowAndRetainedLimitStayExplicit() {
        let (state, receiver) = eventState::new("en0");
        state.receive(
            Err(io::Error::other("private malformed input")),
            macosConnectionEvent::linkChanged,
        );
        let mut events = Vec::new();
        let error = wait(
            &receiver,
            &state,
            Instant::now() + Duration::from_secs(1),
            &mut events,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!format!("{error:?}").contains("private"));
        for _ in 0..9 {
            state.send(Ok(macosConnectionEvent::linkChanged));
        }
        assert!(state.lost());
        assert!(wait(&receiver, &state, Instant::now(), &mut events).is_err());
        let (state, receiver) = eventState::new("en0");
        state.send(Ok(macosConnectionEvent::linkChanged));
        let mut events = vec![macosConnectionEvent::powerChanged; 128];
        assert_eq!(
            wait(
                &receiver,
                &state,
                Instant::now() + Duration::from_secs(1),
                &mut events
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(events, vec![macosConnectionEvent::powerChanged; 128]);
        drop(receiver);
        state.send(Ok(macosConnectionEvent::linkChanged));
        assert!(state.lost());
    }
    #[test]
    fn quietWindowAndNativePartialFailureDoNotInferConnectivity() {
        let (state, receiver) = eventState::new("en0");
        let mut events = Vec::new();
        wait(
            &receiver,
            &state,
            Instant::now() + Duration::from_millis(1),
            &mut events,
        )
        .unwrap();
        assert!(events.is_empty());
        let mut expected = detail();
        expected
            .partial
            .events
            .push(macosConnectionEvent::linkChanged);
        expected.nativeDomain = Some("CWErrorDomain".into());
        expected.nativeCode = Some(-7);
        expected.cleanupNativeDomain = Some("CWErrorDomain".into());
        expected.cleanupNativeCode = Some(-8);
        expected.notificationLoss = true;
        let error = finish(
            Err(io::Error::other("private native description")),
            expected.clone(),
        )
        .unwrap_err();
        assert!(!format!("{error:?}").contains("private"));
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<macosConnectionObservationError>()
                .unwrap(),
            &expected
        );
        assert!(finish(Ok(()), expected).is_err());
        let mut cleanup = detail();
        cleanup.cleanupNativeCode = Some(1);
        assert!(finish(Ok(()), cleanup).is_err());
    }
}
