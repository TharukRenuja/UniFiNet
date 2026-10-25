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
#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use std::{net::UdpSocket, time::Duration};
    use unifinet::{
        observe::traffic::{
            flowReadout, openWindowsFlowConsumer, providerLosses, startWindowsTrace,
            trafficIdentity, windowsTracePhase,
        },
        system::socketProtocol,
    };
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    let receiver = UdpSocket::bind("127.0.0.1:0")?;
    sender.set_write_timeout(Some(Duration::from_secs(1)))?;
    receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
    let local = sender.local_addr()?;
    let remote = receiver.local_addr()?;
    let processId = std::process::id();
    let mut controller = startWindowsTrace()?;
    let (mut consumer, mut reader) = openWindowsFlowConsumer(&mut controller, 16384)?;
    let control = consumer.cancellation();
    if control.readPhase() != windowsTracePhase::notStarted {
        return Err("Unexpected initial consumer phase".into());
    }
    let cancellation = control.clone();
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
    let readout = reader.readFlowData(&mut controller, 16384);
    let stopped = controller.stopWithStatus();
    println!(
        "processing={processing:?} consumerClose={closed:?} nativeStatus={nativeStatus:?} controllerStop={stopped:?}"
    );
    let completion = processing?;
    if control.readPhase() != windowsTracePhase::finished {
        return Err("Consumer did not publish completed processing".into());
    }
    closed?;
    nativeStatus?;
    let finalStatus = stopped?.ok_or("Missing owned stop-time statistics")?;
    let batch = match readout? {
        flowReadout::eventWindow {
            window,
            losses: Some(providerLosses::windowsEtw { .. }),
        } => window,
        _ => return Err("Missing shared Windows event-window/loss readout".into()),
    };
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
    println!(
        "windowRecords={} capacityDroppedEvents={}",
        batch.records.len(),
        batch.capacityDroppedEvents
    );
    let owned: Vec<_> = batch
        .records
        .iter()
        .filter(|event| {
            event.flow.protocol == socketProtocol::udp
                && event.flow.identity == (trafficIdentity::processIdOnly { processId })
                && event.byteBasis == "windowsUdpIpV2Size"
        })
        .collect();
    let sent = owned.iter().any(|event| {
        let flow = &event.flow;
        flow.localEndpoint.address == local.ip()
            && flow.localEndpoint.port == local.port()
            && flow.remoteEndpoint.address == remote.ip()
            && flow.remoteEndpoint.port == remote.port()
            && flow.sentBytes > 0
    });
    let received = owned.iter().any(|event| {
        let flow = &event.flow;
        flow.localEndpoint.address == remote.ip()
            && flow.localEndpoint.port == remote.port()
            && flow.remoteEndpoint.address == local.ip()
            && flow.remoteEndpoint.port == local.port()
            && flow.receivedBytes > 0
    });
    if !sent
        || !received
        || batch.capacityDroppedEvents != 0
        || batch.processTimeBasis.is_some()
        || batch.remainingRecords != 0
        || !reader.readFlows(16384)?.records.is_empty()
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
