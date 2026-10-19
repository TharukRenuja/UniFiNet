fn main() -> std::io::Result<()> {
    let snapshot =
        unifinet::system::counters::listInterfaceCounters(std::time::Duration::from_secs(3), 1024)?;
    println!(
        "{}: {} interfaces; truncated={}",
        snapshot.provider,
        snapshot.records.len(),
        snapshot.truncated
    );
    Ok(())
}
