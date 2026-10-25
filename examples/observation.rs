//! Common observation-stream proof; opt-in Windows execution only.
#![allow(non_snake_case)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        println!("No observation started. Use --run only in a supervised disposable Windows VM.");
        return Ok(());
    }
    if args.len() != 1 || args[0] != "--run" {
        return Err("Expected only --run".into());
    }
    run()
}
#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use std::{net::UdpSocket, sync::Arc, time::Duration};
    use unifinet::{
        observe::traffic::{
            flowReadout, observationScope, openObservationStream, providerLosses, trafficIdentity,
        },
        system::socketProtocol,
    };
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    let receiver = UdpSocket::bind("127.0.0.1:0")?;
    sender.set_write_timeout(Some(Duration::from_secs(1)))?;
    receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
    let local = sender.local_addr()?;
    let remote = receiver.local_addr()?;
    let (session, processor) = openObservationStream(observationScope::system)?;
    let processor = processor.ok_or("Missing Windows processing side")?;
    let session = Arc::new(session);
    sender.send_to(&[42; 32], remote)?;
    let mut payload = [0; 32];
    if receiver.recv_from(&mut payload)? != (32, local) || payload != [42; 32] {
        return Err("Loopback fixture mismatch".into());
    }
    let control = session.clone();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        control.stopProcessing()
    });
    let processing = processor.process();
    let close = closer.join().map_err(|_| "Stop thread panicked")?;
    processing?;
    close?;
    let flowReadout::eventWindow {
        window,
        losses:
            Some(providerLosses::windowsEtw {
                eventsLost,
                logBuffersLost,
                realTimeBuffersLost,
                decodeFailures,
                ..
            }),
    } = session.readFlowData(0, 16384)?
    else {
        return Err("Missing common Windows readout".into());
    };
    if eventsLost != 0
        || logBuffersLost != 0
        || realTimeBuffersLost != 0
        || decodeFailures != 0
        || window.capacityDroppedEvents != 0
        || window.processTimeBasis.is_some()
        || window.remainingRecords != 0
    {
        return Err("Loss or unexpected window context prevents a clean proof".into());
    }
    let own = |event: &&unifinet::observe::traffic::decodedFlowEvent| {
        event.flow.protocol == socketProtocol::udp
            && event.flow.identity
                == (trafficIdentity::processIdOnly {
                    processId: std::process::id(),
                })
            && event.byteBasis == "windowsUdpIpV2Size"
    };
    let sent = window.records.iter().filter(own).any(|event| {
        event.flow.localEndpoint.address == local.ip()
            && event.flow.localEndpoint.port == local.port()
            && event.flow.remoteEndpoint.address == remote.ip()
            && event.flow.remoteEndpoint.port == remote.port()
            && event.flow.sentBytes > 0
    });
    let received = window.records.iter().filter(own).any(|event| {
        event.flow.localEndpoint.address == remote.ip()
            && event.flow.localEndpoint.port == remote.port()
            && event.flow.remoteEndpoint.address == local.ip()
            && event.flow.remoteEndpoint.port == local.port()
            && event.flow.receivedBytes > 0
    });
    if !sent || !received {
        return Err("Missing controlled common-stream evidence".into());
    }
    println!(
        "Common stream verified controlled UDP send/receive; records={}, no reported loss.",
        window.records.len()
    );
    let finalLosses = Arc::try_unwrap(session)
        .map_err(|_| "Query session still shared")?
        .closeWithLosses()?;
    match finalLosses {
        Some(providerLosses::windowsEtw {
            eventsLost: 0,
            logBuffersLost: 0,
            realTimeBuffersLost: 0,
            decodeFailures: 0,
            ..
        }) => (),
        _ => return Err("Missing or nonzero final Windows loss report".into()),
    }
    println!("Explicit close acknowledged; independently verify native session cleanup.");
    Ok(())
}
#[cfg(not(windows))]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Use the separate dedicated-cgroup proof on Linux",
    )
    .into())
}
