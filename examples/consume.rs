//! Explicit disposable-Windows-VM proof; default path starts nothing.
#![allow(non_snake_case)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.is_empty() {
        println!("No trace started. Use --run only in a supervised disposable Windows VM.");
        return Ok(());
    }
    if arguments.len() != 1 || arguments[0] != "--run" {
        return Err("Expected only --run; no trace started".into());
    }
    run()
}
#[cfg(any(windows, test))]
fn isUnsupportedHeader(kind: std::io::ErrorKind, nativeCode: Option<i32>) -> bool {
    kind == std::io::ErrorKind::Unsupported && nativeCode.is_none()
}
#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        net::UdpSocket,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };
    use unifinet::{
        observe::{
            traffic::{openWindowsTraceConsumer, startWindowsTrace, trafficIdentity},
            window::flowWindow,
        },
        system::socketProtocol,
    };
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    let receiver = UdpSocket::bind("127.0.0.1:0")?;
    sender.set_write_timeout(Some(Duration::from_secs(1)))?;
    receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
    let local = sender.local_addr()?;
    let remote = receiver.local_addr()?;
    let observed = Arc::new((AtomicBool::new(false), AtomicBool::new(false)));
    let firstError = Arc::new(Mutex::new(None));
    let window = Arc::new(Mutex::new(flowWindow::new(2, None)?));
    let totals = window.clone();
    let flags = observed.clone();
    let failure = firstError.clone();
    let processId = std::process::id();
    let mut controller = startWindowsTrace()?;
    let mut consumer = openWindowsTraceConsumer(&mut controller, move |result| {
        match result {
            Ok(event)
                if event.flow.protocol == socketProtocol::udp
                    && event.flow.identity == (trafficIdentity::processIdOnly { processId }) =>
            {
                let flow = &event.flow;
                let mut matched = false;
                if flow.localEndpoint.address == local.ip()
                    && flow.localEndpoint.port == local.port()
                    && flow.remoteEndpoint.address == remote.ip()
                    && flow.remoteEndpoint.port == remote.port()
                    && flow.sentBytes > 0
                {
                    flags.0.store(true, Ordering::SeqCst);
                    matched = true;
                }
                if flow.localEndpoint.address == remote.ip()
                    && flow.localEndpoint.port == remote.port()
                    && flow.remoteEndpoint.address == local.ip()
                    && flow.remoteEndpoint.port == local.port()
                    && flow.receivedBytes > 0
                {
                    flags.1.store(true, Ordering::SeqCst);
                    matched = true;
                }
                if matched {
                    let result = totals.lock().unwrap().record(event);
                    let error = match result {
                        Ok(true) => None,
                        Ok(false) => {
                            Some(std::io::Error::other("Controlled window exceeded two keys"))
                        }
                        Err(error) => Some(error),
                    };
                    if let Some(error) = error {
                        let mut first = failure.lock().unwrap();
                        if first.is_none() {
                            *first = Some(error);
                        }
                        return false;
                    }
                }
            }
            Err(error) if !isUnsupportedHeader(error.kind(), error.raw_os_error()) => {
                let mut first = failure.lock().unwrap();
                if first.is_none() {
                    *first = Some(error);
                }
            }
            _ => (),
        }
        true
    })?;
    let cancellation = consumer.cancellation();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        cancellation.close()
    });
    sender.send_to(&[42; 32], remote)?;
    let mut payload = [0; 32];
    let received = receiver.recv_from(&mut payload)?;
    if received != (32, local) || payload != [42; 32] {
        return Err("Loopback fixture mismatch".into());
    }
    let processing = consumer.process();
    let closed = closer.join().map_err(|_| "Close thread panicked")?;
    let nativeStatus = controller.readStatus();
    let stopped = controller.stopWithStatus();
    println!(
        "processing={processing:?} consumerClose={closed:?} nativeStatus={nativeStatus:?} controllerStop={stopped:?}"
    );
    let completion = processing?;
    closed?;
    nativeStatus?;
    let finalStatus = stopped?.ok_or("Missing owned stop-time statistics")?;
    if let Some(error) = firstError.lock().unwrap().take() {
        return Err(error.into());
    }
    println!("providerLosses={:?}", completion.lossReport(&finalStatus));
    if completion.decodeFailures != 0 {
        return Err("Consumer reported decoding failures".into());
    }
    if finalStatus.eventsLost != 0
        || finalStatus.logBuffersLost != 0
        || finalStatus.realTimeBuffersLost != 0
    {
        return Err("Native trace loss prevents a clean delivery proof".into());
    }
    if !observed.0.load(Ordering::SeqCst) || !observed.1.load(Ordering::SeqCst) {
        return Err("Missing owned IPv4 UDP send/receive evidence".into());
    }
    let batch = window.lock().unwrap().take();
    println!(
        "windowRecords={} capacityDroppedEvents={}",
        batch.records.len(),
        batch.capacityDroppedEvents
    );
    if batch.records.len() != 2
        || batch.capacityDroppedEvents != 0
        || batch.processTimeBasis.is_some()
        || !batch.records.iter().any(|event| event.flow.sentBytes > 0)
        || !batch
            .records
            .iter()
            .any(|event| event.flow.receivedBytes > 0)
    {
        return Err("Missing bounded owned flow-window evidence".into());
    }
    println!(
        "Owned IPv4 UDP delivery and bounded window observed; no full accounting or crash-cleanup claim."
    );
    Ok(())
}
#[cfg(not(windows))]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows consumer proof requires Windows",
    )
    .into())
}

#[cfg(test)]
mod checks {
    use super::isUnsupportedHeader;
    use std::io::ErrorKind;
    #[test]
    fn nativeUnsupportedFailureIsNotIgnoredAsHeaderMetadata() {
        assert!(isUnsupportedHeader(ErrorKind::Unsupported, None));
        assert!(!isUnsupportedHeader(ErrorKind::Unsupported, Some(50)));
        assert!(!isUnsupportedHeader(ErrorKind::InvalidData, None));
        assert!(!isUnsupportedHeader(ErrorKind::PermissionDenied, Some(5)));
    }
}
