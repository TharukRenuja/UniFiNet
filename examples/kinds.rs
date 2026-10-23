//! Read-only native kind inventory; print counts without names or local identifiers.
fn main() -> std::io::Result<()> {
    let snapshot =
        unifinet::system::links::listInterfaceKinds(std::time::Duration::from_secs(3), 128)?;
    println!(
        "provider={:?} records={} kindStrings={} truncated={}",
        snapshot.provider,
        snapshot.records.len(),
        snapshot
            .records
            .iter()
            .filter(|record| record.nativeKind.is_some())
            .count(),
        snapshot.truncated
    );
    Ok(())
}
