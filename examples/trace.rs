//! Opt-in Windows controller proof; no real-time consumer or packet export.
#![allow(non_snake_case)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.is_empty() {
        println!("No trace started. Use --run explicitly in a disposable Windows VM.");
        return Ok(());
    }
    if arguments.len() != 1 || arguments[0] != "--run" {
        return Err("Expected only --run; no trace started".into());
    }
    run()
}
#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use unifinet::observe::traffic::startWindowsTrace;
    use windows_sys::Win32::System::Diagnostics::Etw::EVENT_TRACE_FLAG_NETWORK_TCPIP;
    let mut controller = startWindowsTrace()?;
    let status = controller.readStatus()?;
    if status.enabledFlags & EVENT_TRACE_FLAG_NETWORK_TCPIP == 0 {
        return Err("Native trace did not retain requested network flag".into());
    }
    let collision = startWindowsTrace()
        .err()
        .ok_or("Second controller unexpectedly started")?;
    if collision.kind() != std::io::ErrorKind::AlreadyExists {
        return Err(collision.into());
    }
    let stopped = controller
        .stopWithStatus()?
        .ok_or("Missing native stop-time statistics")?;
    println!("stopStatus={stopped:?}");
    if controller.stopWithStatus()?.is_some() {
        return Err("Repeated stop unexpectedly returned fresh statistics".into());
    }
    controller.stop()?;
    if controller.readStatus().err().map(|error| error.kind())
        != Some(std::io::ErrorKind::BrokenPipe)
    {
        return Err("Stopped controller query was not rejected".into());
    }
    println!(
        "Controller query/collision/explicit-stop checks passed; no consumer or crash-cleanup proof."
    );
    Ok(())
}
#[cfg(not(windows))]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows controller proof requires Windows",
    )
    .into())
}
