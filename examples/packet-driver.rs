//! Explicit installed-driver probe; not part of ordinary smoke tests.
use std::{io, path::Path};
fn main() -> io::Result<()> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.len() != 1 && !(arguments.len() == 2 && arguments[1] == "--cancel") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Pass one trusted absolute local WinDivert DLL path, optionally followed by --cancel",
        ));
    }
    if arguments.len() == 2 {
        let elapsed = unifinet::diagnostics::driver::probeWindowsPacketCancellation(
            Path::new(&arguments[0]),
            std::time::Duration::from_millis(10),
        )?;
        println!(
            "{}",
            serde_json::json!({"cancellationAcknowledged":true,"elapsedSeconds":elapsed.as_secs_f64()})
        );
        return Ok(());
    }
    let version =
        unifinet::diagnostics::driver::probeWindowsPacketDriver(Path::new(&arguments[0]))?;
    println!(
        "{}",
        serde_json::json!({"major":version.major,"minor":version.minor})
    );
    Ok(())
}
