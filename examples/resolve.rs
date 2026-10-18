fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addresses = unifinet::system::dns::resolveHost("127.0.0.1", 443)?;
    assert_eq!(addresses.len(), 1);
    assert!(addresses[0].ip().is_loopback());
    assert_eq!(addresses[0].port(), 443);
    println!("Resolved numeric loopback input without an external DNS dependency");
    Ok(())
}
