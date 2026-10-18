fn main() -> std::io::Result<()> {
    let result = unifinet::system::sockets::listSocketDescriptors(
        std::process::id(),
        std::time::Duration::from_secs(3),
        1024,
    )?;
    println!(
        "{}: {} socket descriptors; truncated={}",
        result.provider,
        result.records.len(),
        result.truncated
    );
    Ok(())
}
