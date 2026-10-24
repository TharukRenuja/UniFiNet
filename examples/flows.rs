//! Pure policy evaluation; no connection, elevation or firewall installation.
#![allow(non_snake_case)]
use unifinet::{
    control::{
        firewall::subnetBlock,
        flows::{flowDecision, flowDirection, flowPolicy},
    },
    system::socketProtocol,
};
fn main() -> std::io::Result<()> {
    let policy = flowPolicy::new(
        1,
        &[subnetBlock {
            network: "192.0.2.0".parse().unwrap(),
            prefixLength: 24,
            port: 443,
            protocol: socketProtocol::tcp,
        }],
    )?;
    for (destination, expected) in [
        (
            Some("192.0.2.1:443".parse().unwrap()),
            flowDecision::block { ruleIndex: 0 },
        ),
        (Some("192.0.3.1:443".parse().unwrap()), flowDecision::allow),
        (None, flowDecision::insufficientEvidence),
    ] {
        let result = policy.evaluate(
            Some(flowDirection::outbound),
            destination,
            Some(socketProtocol::tcp),
        );
        assert_eq!(result.decision, expected);
        let action = match result.decision {
            flowDecision::allow => "allow decision",
            flowDecision::block { .. } => "block decision",
            flowDecision::insufficientEvidence | flowDecision::outOfScope => {
                "host must explicitly defer or handle"
            }
            _ => "unknown future decision: host must explicitly handle",
        };
        println!("revision={} {action}", result.revision);
    }
    // The host owns authenticated policy updates, revocation and native verdict delivery.
    Ok(())
}
