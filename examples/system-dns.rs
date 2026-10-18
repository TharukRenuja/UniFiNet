fn main() -> std::io::Result<()> {
    let snapshot = unifinet::system::dns::getDnsConfiguration()?;
    println!(
        "{}: {} configured servers, {} domains",
        snapshot.provider,
        snapshot.servers.len(),
        snapshot.domains.len()
    );
    Ok(())
}
