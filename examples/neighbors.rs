fn main() -> std::io::Result<()> {
    use unifinet::system::{addressFamily, neighbors::listNeighbors};
    for family in [addressFamily::ipv4, addressFamily::ipv6] {
        let result = listNeighbors(family, std::time::Duration::from_secs(3), 1024)?;
        println!(
            "{:?}: {} cached neighbors; truncated={}",
            family,
            result.records.len(),
            result.truncated
        );
    }
    Ok(())
}
