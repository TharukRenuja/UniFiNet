#![allow(non_snake_case)]

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::collections::BTreeSet;
    use unifinet::system::dns::{
        getDnsConfiguration, getDnsLinkConfiguration, planSystemdResolvedDnsRoutes,
        planSystemdResolvedSingleLabelSearches,
    };

    let mut arguments = std::env::args().skip(1);
    let queryName = arguments.next().ok_or("Supply one multi-label DNS name")?;
    if arguments.next().is_some() {
        return Err("Supply exactly one DNS name".into());
    }
    let global = getDnsConfiguration()?;
    let indices = global
        .domains
        .iter()
        .filter_map(|domain| domain.interfaceIndex)
        .chain(
            global
                .servers
                .iter()
                .filter_map(|server| server.interfaceIndex),
        )
        .collect::<BTreeSet<_>>();
    if indices.len() > 256 {
        return Err("More than 256 DNS links are present".into());
    }
    let links = indices
        .into_iter()
        .map(getDnsLinkConfiguration)
        .collect::<Result<Vec<_>, _>>()?;
    if queryName.contains('.') {
        let candidates = planSystemdResolvedDnsRoutes(&global, &links, &queryName)?;
        println!(
            "provider={} links={} candidates={}",
            global.provider,
            links.len(),
            candidates.len()
        );
        for candidate in candidates {
            println!(
                "scope={} reason={:?} matchedLabels={:?}",
                candidate
                    .interfaceIndex
                    .map_or_else(|| "global".to_owned(), |index| index.to_string()),
                candidate.reason,
                candidate.matchedLabels
            );
        }
    } else {
        let plan = planSystemdResolvedSingleLabelSearches(&global, &links, &queryName)?;
        let routeCount = plan
            .candidates
            .iter()
            .map(|candidate| candidate.routes.len())
            .sum::<usize>();
        println!(
            "provider={} links={} searchCandidates={} routeCandidates={} truncated={}",
            global.provider,
            links.len(),
            plan.candidates.len(),
            routeCount,
            plan.truncated
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This read-only systemd-resolved example requires Linux.");
    std::process::exit(2);
}
