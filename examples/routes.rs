fn main() -> std::io::Result<()> {
    use unifinet::system::{addressFamily, routes::listRoutes};
    for family in [addressFamily::ipv4, addressFamily::ipv6] {
        let result = listRoutes(family, std::time::Duration::from_secs(3), 1024)?;
        println!(
            "{:?}: {} route rows; truncated={}",
            family,
            result.records.len(),
            result.truncated
        );
    }
    Ok(())
}
