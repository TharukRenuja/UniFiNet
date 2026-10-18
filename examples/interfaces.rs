fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addresses = unifinet::system::interfaces::listInterfaceAddresses()?;
    assert!(addresses.iter().all(|address| !address.name.is_empty()));
    // Print counts only: local interface names and addresses can be sensitive.
    println!(
        "Found {} interface address records in this process context",
        addresses.len()
    );
    Ok(())
}
