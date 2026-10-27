//! Explicit installed-driver probe; not part of ordinary smoke tests.
use std::{io, path::Path};
fn main() -> io::Result<()> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Pass one trusted absolute local WinDivert DLL path",
        ));
    }
    let version =
        unifinet::diagnostics::driver::probeWindowsPacketDriver(Path::new(&arguments[0]))?;
    println!(
        "{}",
        serde_json::json!({"major":version.major,"minor":version.minor})
    );
    Ok(())
}
