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
    use std::{
        net::UdpSocket,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };
    use unifinet::{
        observe::traffic::{openWindowsTraceConsumer, startWindowsTrace, trafficIdentity},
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
                let flow = event.flow;
                if flow.localEndpoint.address == local.ip()
                    && flow.localEndpoint.port == local.port()
                    && flow.remoteEndpoint.address == remote.ip()
                    && flow.remoteEndpoint.port == remote.port()
                    && flow.sentBytes > 0
                {
                    flags.0.store(true, Ordering::SeqCst);
                }
                if flow.localEndpoint.address == remote.ip()
                    && flow.localEndpoint.port == remote.port()
                    && flow.remoteEndpoint.address == local.ip()
                    && flow.remoteEndpoint.port == local.port()
                    && flow.receivedBytes > 0
                {
                    flags.1.store(true, Ordering::SeqCst);
                }
            }
            Err(error) if error.kind() != std::io::ErrorKind::Unsupported => {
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
    let stopped = controller.stop();
    println!(
        "processing={processing:?} consumerClose={closed:?} nativeStatus={nativeStatus:?} controllerStop={stopped:?}"
    );
    processing?;
    closed?;
    nativeStatus?;
    stopped?;
    if let Some(error) = firstError.lock().unwrap().take() {
        return Err(error.into());
    }
    if !observed.0.load(Ordering::SeqCst) || !observed.1.load(Ordering::SeqCst) {
        return Err("Missing owned IPv4 UDP send/receive evidence".into());
    }
    println!("Owned IPv4 UDP event delivery observed; no full accounting or crash-cleanup claim.");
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
