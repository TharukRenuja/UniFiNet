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
#[test]
fn nativeConfigurationValidationAndDebugStayExplicit() {
    use std::{ffi::OsString, io, time::Duration};
    use unifinet::system::proxies::{nativeProxyConfiguration, readProxyConfiguration};
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            readProxyConfiguration(timeout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let value = nativeProxyConfiguration::windowsCurrentUser {
        autoDetect: true,
        nativeProxyList: Some(OsString::from("fakeUser:fakePassword@proxy.invalid")),
        nativeBypassList: Some(OsString::from("private.invalid")),
        autoConfigUrl: Some(OsString::from("https://pac.invalid/private")),
    };
    let debug = format!("{value:?}");
    assert!(debug.contains("[redacted]"));
    for secret in [
        "fakeUser",
        "fakePassword",
        "proxy.invalid",
        "private.invalid",
        "pac.invalid",
    ] {
        assert!(!debug.contains(secret));
    }
    #[cfg(not(windows))]
    assert_eq!(
        readProxyConfiguration(Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(windows)]
#[test]
fn nativeWindowsCurrentUserSettingsOrDocumentedAbsence() {
    use unifinet::system::proxies::{nativeProxyConfiguration, readProxyConfiguration};
    match readProxyConfiguration(std::time::Duration::from_secs(3)) {
        Ok(nativeProxyConfiguration::windowsCurrentUser { .. }) => {}
        Ok(_) => panic!("Unexpected native proxy provider"),
        Err(error) => assert_eq!(
            error.raw_os_error(),
            Some(2),
            "Native proxy read failed: {error}"
        ),
    }
}
