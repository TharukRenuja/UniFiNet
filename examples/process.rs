fn main() -> std::io::Result<()> {
    let process = unifinet::system::processes::openProcess(std::process::id())?;
    println!(
        "Current process: running={}, basis={}",
        process.isRunning()?,
        process.identity().start.basis
    );
    Ok(())
}
