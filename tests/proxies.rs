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
    #[cfg(not(any(windows, target_os = "macos")))]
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

#[test]
fn macosSettingsDebugRedactsAllRawFields() {
    use unifinet::system::proxies::{
        macosProxyServer, macosProxySettings, nativeProxyConfiguration,
    };
    let settings = macosProxySettings {
        servers: vec![macosProxyServer {
            protocol: "http",
            enabled: Some(false),
            host: Some("private.invalid".into()),
            port: Some(1234),
        }],
        autoConfigEnabled: Some(true),
        autoConfigUrl: Some("https://pac.invalid/private".into()),
        autoConfigJavaScriptPresent: true,
        autoDiscoveryEnabled: None,
        excludeSimpleHostnames: None,
        exceptions: Some(vec!["bypass.invalid".into()]),
        unhandledKeys: vec!["privateKey".into()],
    };
    let debug = format!(
        "{:?}",
        nativeProxyConfiguration::macosDynamicStore { settings }
    );
    assert!(debug.contains("[redacted]"));
    for value in [
        "private.invalid",
        "pac.invalid",
        "bypass.invalid",
        "privateKey",
    ] {
        assert!(!debug.contains(value));
    }
}
#[cfg(target_os = "macos")]
#[test]
fn nativeMacRawSettingsOrDocumentedMissingKey() {
    use unifinet::system::proxies::{
        nativeProxyConfiguration, proxyProviderError, readProxyConfiguration,
    };
    match readProxyConfiguration(std::time::Duration::from_secs(3)) {
        Ok(nativeProxyConfiguration::macosDynamicStore { settings }) => {
            assert!(settings.servers.len() <= 3);
            assert!(format!("{settings:?}").contains("[redacted]"));
        }
        Ok(_) => panic!("Unexpected native proxy provider"),
        Err(error) => {
            let native = error
                .get_ref()
                .and_then(|value| value.downcast_ref::<proxyProviderError>())
                .expect("Expected native SystemConfiguration status");
            assert_eq!(native.nativeCode, 1004, "Native proxy read failed: {error}");
        }
    }
}
#[cfg(feature = "gnomeProxy")]
#[test]
fn gnomeProviderValidationAndDebugStayExplicit() {
    use std::{io, time::Duration};
    use unifinet::system::proxies::{
        gnomeProxyServer, gnomeProxySettings, nativeProxyConfiguration, readGnomeProxyConfiguration,
    };
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            readGnomeProxyConfiguration(timeout).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let settings = gnomeProxySettings {
        mode: "manual".into(),
        useSameProxy: true,
        autoConfigUrl: "https://pac.invalid".into(),
        bypassHosts: vec!["bypass.invalid".into()],
        servers: vec![gnomeProxyServer {
            protocol: "http",
            host: "private.invalid".into(),
            port: 8080,
        }],
        httpAuthenticationEnabled: true,
    };
    let debug = format!(
        "{:?}",
        nativeProxyConfiguration::gnomeGSettings { settings }
    );
    for value in ["pac.invalid", "bypass.invalid", "private.invalid"] {
        assert!(!debug.contains(value));
    }
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        readGnomeProxyConfiguration(Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(all(feature = "gnomeProxy", target_os = "linux"))]
#[test]
#[ignore = "Explicit ordinary-user GNOME settings read; no desktop detection or configuration writes"]
fn nativeGnomeProviderSnapshot() {
    let result =
        unifinet::system::proxies::readGnomeProxyConfiguration(std::time::Duration::from_secs(3))
            .unwrap();
    assert!(matches!(
        result,
        unifinet::system::proxies::nativeProxyConfiguration::gnomeGSettings { .. }
    ));
    println!("{result:?}");
}
#[cfg(feature = "proxyResolve")]
#[test]
fn resolutionRejectsInvalidTargetsAndDeadlinesWithoutNativeLookup() {
    use std::{io, time::Duration};
    use unifinet::system::proxies::resolveProxyForUri;
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            resolveProxyForUri("https://target.invalid/", timeout)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for uri in [
        "relative",
        "file:///private",
        "mailto:private@example.invalid",
        "https://fake:secret@target.invalid/",
        "https://target.invalid/\nsecret",
        "https://target.invalid/\0",
        &"x".repeat(8193),
    ] {
        let error = resolveProxyForUri(uri, Duration::from_secs(1)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!error.to_string().contains("secret"));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    assert_eq!(
        resolveProxyForUri("https://target.invalid/", Duration::from_secs(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(all(feature = "proxyResolve", target_os = "linux"))]
#[test]
fn isolatedDefaultResolverFacadeUsesDummyProvider() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "dummyResolverChildFixture",
            "--ignored",
            "--nocapture",
        ])
        .env_clear()
        .env("unifinetProxyProof", "dummyResolver")
        .env("GIO_USE_PROXY_RESOLVER", "dummy")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private"));
}
#[cfg(all(feature = "proxyResolve", target_os = "linux"))]
#[test]
#[ignore = "Internal child fixture; selects and verifies dummy provider before URL lookup"]
fn dummyResolverChildFixture() {
    use gio::prelude::ObjectExt;
    assert_eq!(
        std::env::var("unifinetProxyProof").as_deref(),
        Ok("dummyResolver")
    );
    assert_eq!(
        gio::ProxyResolver::default().type_().name(),
        "GDummyProxyResolver"
    );
    assert_eq!(
        unifinet::system::proxies::readProxyResolverType().unwrap(),
        "GDummyProxyResolver"
    );
    let result = unifinet::system::proxies::resolveProxyForUri(
        "https://target.invalid/private",
        std::time::Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(result.nativeResolverType, "GDummyProxyResolver");
    assert_eq!(result.candidates.len(), 1);
    assert_eq!(result.candidates[0].nativeUri, "direct://");
    println!("{result:?}");
}

#[cfg(all(target_os = "macos", feature = "proxyResolve"))]
#[test]
#[ignore = "Manual CFNetwork URL resolution; may evaluate PAC or perform DNS/network work"]
fn nativeMacProxyResolution() {
    use std::time::Duration;
    let target =
        std::env::var("unifinetProxyTarget").expect("set an explicit non-sensitive test URL");
    let result =
        unifinet::system::proxies::resolveProxyForUri(&target, Duration::from_secs(5)).unwrap();
    assert_eq!(result.provider, "macosCFNetwork");
    assert_eq!(result.nativeResolverType, "CFNetworkCopyProxiesForURL");
    assert!(result.candidates.len() <= 256);
    println!(
        "provider={} candidates={}",
        result.provider,
        result.candidates.len()
    );
}

#[cfg(all(windows, feature = "proxyResolve"))]
#[test]
#[ignore = "Manual current-user WinHTTP resolution; may evaluate PAC or perform WPAD/DNS/network work"]
fn nativeWindowsSystemProxyResolution() {
    use std::time::Duration;
    let target =
        std::env::var("unifinetProxyTarget").expect("set an explicit non-sensitive test URL");
    let result =
        unifinet::system::proxies::resolveWindowsProxyForUri(&target, Duration::from_secs(10))
            .unwrap();
    println!(
        "nativeAccessType={} proxyPresent={} bypassPresent={}",
        result.nativeAccessType,
        result.nativeProxyList.is_some(),
        result.nativeBypassList.is_some()
    );
}

#[cfg(all(windows, feature = "proxyResolve"))]
#[test]
#[ignore = "Explicit native WinHTTP PAC evaluation with a loopback script; no global proxy changes"]
fn nativeExplicitPacUsesLoopbackScriptWithoutApplyingProxy() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };
    use unifinet::system::proxies::resolveWindowsPacForUri;
    assert_eq!(std::env::var("unifinetPacProof").as_deref(), Ok("loopback"));
    for (name, directive, access) in [
        ("direct", "DIRECT", 1),
        ("named", "PROXY 127.0.0.1:43210", 3),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        listener.set_nonblocking(true).unwrap();
        let script = format!("function FindProxyForURL(url, host) {{ return \"{directive}\"; }}");
        let server = thread::spawn(move || -> std::io::Result<()> {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match listener.accept() {
                    Ok((mut connection, _)) => {
                        connection.set_read_timeout(Some(Duration::from_secs(1)))?;
                        connection.set_write_timeout(Some(Duration::from_secs(1)))?;
                        let mut request = [0u8; 4096];
                        let mut used = 0;
                        while used < request.len()
                            && !request[..used].windows(4).any(|value| value == b"\r\n\r\n")
                        {
                            let count = connection.read(&mut request[used..])?;
                            if count == 0 {
                                return Err(std::io::ErrorKind::UnexpectedEof.into());
                            }
                            used += count;
                        }
                        if !request[..used].windows(4).any(|value| value == b"\r\n\r\n") {
                            return Err(std::io::ErrorKind::InvalidData.into());
                        }
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            script.len(),
                            script
                        );
                        connection.write_all(reply.as_bytes())?;
                        return Ok(());
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => return Err(error),
                }
            }
        });
        let resolved = resolveWindowsPacForUri(
            &format!("https://{name}-{unique}.invalid/private"),
            &format!("http://{address}/{name}-{unique}.pac"),
            Duration::from_secs(3),
        );
        let served = server.join().unwrap();
        let resolved = resolved.unwrap();
        served.unwrap();
        assert_eq!(resolved.nativeAccessType, access);
        if access == 1 {
            assert!(resolved.nativeProxyList.is_none());
        } else {
            assert!(
                resolved
                    .nativeProxyList
                    .as_ref()
                    .unwrap()
                    .to_string_lossy()
                    .contains("127.0.0.1:43210")
            );
        }
    }
}

#[cfg(all(feature = "proxyResolve", target_os = "linux"))]
#[test]
#[ignore = "Requires installed GIO libproxy module with KDE provider; isolated synthetic configuration"]
fn nativeKdeProxySettingsThroughGio() {
    let folder = std::env::temp_dir().join(format!(
        "unifinet-kde-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&folder).unwrap();
    for reversed in [false, true] {
        std::fs::write(folder.join("kioslaverc"), format!(
            "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 3128\nhttpsProxy=http://127.0.0.1 3128\nNoProxyFor=bypass.invalid\nReversedException={}\n", u8::from(reversed)
        )).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "kdeResolverChildFixture",
                "--ignored",
                "--nocapture",
            ])
            .env_clear()
            .env(
                "unifinetProxyProof",
                if reversed { "kdeReverse" } else { "kdeManual" },
            )
            .env("GIO_USE_PROXY_RESOLVER", "libproxy")
            .env("GIO_USE_NETWORK_MONITOR", "base")
            .env("PX_FORCE_CONFIG", "config-kde")
            .env("XDG_CURRENT_DESKTOP", "KDE")
            .env("XDG_CONFIG_HOME", &folder)
            .env("HOME", &folder)
            .output()
            .unwrap();
        if !output.status.success() {
            std::fs::remove_dir_all(&folder).unwrap();
            panic!(
                "Isolated KDE provider check failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    std::fs::remove_dir_all(folder).unwrap();
}

#[cfg(all(feature = "proxyResolve", target_os = "linux"))]
#[test]
#[ignore = "Internal fixture, run only by nativeKdeProxySettingsThroughGio"]
fn kdeResolverChildFixture() {
    use unifinet::system::proxies::{readProxyResolverType, resolveProxyForUri};
    let mode = std::env::var("unifinetProxyProof").unwrap();
    assert!(matches!(mode.as_str(), "kdeManual" | "kdeReverse"));
    assert_eq!(readProxyResolverType().unwrap(), "GLibproxyResolver");
    for bypass in [false, true] {
        let target = if bypass {
            "https://bypass.invalid/"
        } else {
            "https://target.invalid/"
        };
        let result = resolveProxyForUri(target, std::time::Duration::from_secs(3)).unwrap();
        let direct = bypass != (mode == "kdeReverse");
        assert_eq!(result.candidates.len(), 1);
        assert_eq!(
            result.candidates[0].nativeUri,
            if direct {
                "direct://"
            } else {
                "http://127.0.0.1:3128"
            }
        );
    }
}
