fn main() -> std::io::Result<()> {
    let snapshot =
        unifinet::system::queues::listQueueDisciplines(std::time::Duration::from_secs(3), 16384)?;
    println!(
        "queueCount={} countersReported={} truncated={}",
        snapshot.records.len(),
        snapshot
            .records
            .iter()
            .filter(|row| row.counters.is_some())
            .count(),
        snapshot.truncated
    );
    Ok(())
}
