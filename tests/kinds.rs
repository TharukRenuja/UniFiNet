#![cfg(feature = "linkInfo")]
#![allow(non_snake_case)]
#[cfg(target_os = "linux")]
#[test]
fn liveLinuxKindInventoryKeepsNativeScopeAndBounds() {
    use unifinet::system::links::{interfaceKindProvider, listInterfaceKinds};
    let snapshot = listInterfaceKinds(std::time::Duration::from_secs(3), 128).unwrap();
    assert_eq!(snapshot.provider, interfaceKindProvider::linuxRtnetlink);
    assert!(snapshot.queryFinished >= snapshot.queryStarted);
    assert!(snapshot.records.len() <= 128);
    let mut indices = std::collections::HashSet::new();
    for row in &snapshot.records {
        assert!(row.interfaceIndex > 0 && indices.insert(row.interfaceIndex));
        assert!(row.nativeType <= u16::MAX as u32);
        assert_eq!(row.nativeTunnelType, None);
        assert!(
            row.nativeKind
                .as_ref()
                .is_none_or(|value| !value.is_empty() && value.len() <= 128)
        );
    }
    let limited = listInterfaceKinds(std::time::Duration::from_secs(3), 1).unwrap();
    assert!(limited.records.len() <= 1);
}
