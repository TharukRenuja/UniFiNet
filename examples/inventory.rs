#![allow(non_snake_case)]
fn main() -> std::io::Result<()> {
    let links = unifinet::system::inventory::listInterfaceLinks()?;
    let routes = unifinet::system::inventory::listRouteSummaries()?;
    println!(
        "Native snapshot: {} links and {} route summaries",
        links.len(),
        routes.len()
    );
    Ok(())
}
