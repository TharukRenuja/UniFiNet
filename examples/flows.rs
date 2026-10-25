//! Pure policy evaluation; no connection, elevation or firewall installation.
#![allow(non_snake_case)]
use unifinet::{
    control::{
        firewall::subnetBlock,
        flows::{flowDecision, flowDirection, flowPolicy, flowPolicyState},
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
    let mut publication = flowPolicyState::default();
    publication.publish(policy)?;
    let policy = publication
        .snapshot()
        .ok_or_else(|| std::io::Error::other("Policy unavailable"))?;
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
    publication.revoke(1)?;
    assert!(publication.snapshot().is_none());
    assert!(publication.publish(flowPolicy::new(1, &[])?).is_err());
    publication.publish(flowPolicy::new(2, &[])?)?;
    assert_eq!(publication.revision(), 2);
    println!("Revocation withheld policy; stale regrant rejected; newer publication accepted.");
    #[cfg(feature = "macosFilter")]
    {
        use unifinet::control::flows::{
            macosFilterAction, macosFilterFallback, macosFilterPolicyUpdate,
        };
        let update = macosFilterPolicyUpdate::publish {
            policy: flowPolicy::new(3, &[])?,
            fallback: macosFilterFallback {
                insufficientEvidence: macosFilterAction::drop,
                outOfScope: macosFilterAction::drop,
            },
        };
        let bytes = update.encode()?;
        assert_eq!(macosFilterPolicyUpdate::decode(&bytes)?.revision(), 3);
        println!("Bounded policy record round-trip passed; no native preferences changed.");
    }
    // The host authenticates updates and owns native verdict delivery.
    Ok(())
}
