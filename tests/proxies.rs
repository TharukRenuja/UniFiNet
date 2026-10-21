#![cfg(feature = "proxyInfo")]
#![allow(non_snake_case)]
#[test]
fn processEnvironmentUsesOnlyExplicitChildVariables() {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "--exact",
            "proxyEnvironmentChildFixture",
            "--ignored",
            "--nocapture",
        ])
        .env_clear()
        .env("unifinetProxyProof", "isolatedChild")
        .env(
            "HTTP_PROXY",
            "http://fakeUser:fakePassword@proxy.invalid:8080",
        )
        .env("NO_PROXY", "");
    #[cfg(unix)]
    child.env("http_proxy", "socks5://different.invalid:1080");
    let output = child.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.contains("[redacted]"));
    for sensitive in [
        "fakeUser",
        "fakePassword",
        "proxy.invalid",
        "different.invalid",
    ] {
        assert!(!output.contains(sensitive));
    }
}
#[test]
#[ignore = "Internal child fixture, invoked by parent with isolated environment"]
fn proxyEnvironmentChildFixture() {
    assert_eq!(
        std::env::var("unifinetProxyProof").as_deref(),
        Ok("isolatedChild")
    );
    let snapshot = unifinet::system::proxies::readProxyEnvironment().unwrap();
    assert_eq!(snapshot.provider, "processEnvironment");
    let proxy = snapshot
        .variables
        .iter()
        .find(|entry| entry.name == "HTTP_PROXY")
        .unwrap();
    assert_eq!(
        proxy.value,
        "http://fakeUser:fakePassword@proxy.invalid:8080"
    );
    assert!(
        snapshot
            .variables
            .iter()
            .find(|entry| entry.name == "NO_PROXY")
            .unwrap()
            .value
            .is_empty()
    );
    #[cfg(unix)]
    {
        assert_eq!(snapshot.variables.len(), 3);
        assert!(
            snapshot
                .variables
                .iter()
                .any(|entry| entry.name == "http_proxy")
        );
    }
    #[cfg(windows)]
    assert_eq!(snapshot.variables.len(), 2);
    println!("{snapshot:?}");
}
