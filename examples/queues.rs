fn main() -> std::io::Result<()> {
    let snapshot =
        unifinet::system::queues::listQueueDisciplines(std::time::Duration::from_secs(3), 16384)?;
    println!(
        "queueCount={} truncated={}",
        snapshot.records.len(),
        snapshot.truncated
    );
    Ok(())
}
