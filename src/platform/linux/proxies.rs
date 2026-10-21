//! Explicit GNOME GSettings inspection; no desktop auto-selection or credential reads.
#![allow(non_snake_case)]
use crate::system::{
    proxies::{gnomeProxyServer, gnomeProxySettings, nativeProxyConfiguration},
    timeout::remaining,
};
use gio::{Settings, SettingsBackend, SettingsSchemaSource, glib::Variant, prelude::SettingsExt};
use std::{io, time::Instant};
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn open(
    source: &SettingsSchemaSource,
    backend: Option<&SettingsBackend>,
    id: &str,
    path: &str,
    keys: &[(&str, &str)],
) -> io::Result<Settings> {
    let schema = source.lookup(id, true).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Required GNOME proxy schema unavailable",
        )
    })?;
    if schema.path().as_deref() != Some(path) {
        return Err(invalid("Unexpected GNOME proxy schema path"));
    }
    for (key, kind) in keys {
        if !schema.has_key(key) || schema.key(key).value_type().as_str() != *kind {
            return Err(invalid("Missing or incompatible GNOME proxy key"));
        }
    }
    Ok(Settings::new_full(&schema, backend, None))
}
fn text(value: &Variant, budget: &mut usize) -> io::Result<String> {
    let value = value
        .str()
        .ok_or_else(|| invalid("Expected GNOME proxy string"))?;
    if value.len() > 65536 || value.len() > *budget {
        return Err(invalid("GNOME proxy string budget exceeded"));
    }
    *budget -= value.len();
    Ok(value.to_owned())
}
fn flag(value: &Variant) -> io::Result<bool> {
    value
        .get::<bool>()
        .ok_or_else(|| invalid("Expected GNOME proxy boolean"))
}
fn read(
    source: &SettingsSchemaSource,
    backend: Option<&SettingsBackend>,
    deadline: Instant,
) -> io::Result<gnomeProxySettings> {
    remaining(deadline)?;
    let root = open(
        source,
        backend,
        "org.gnome.system.proxy",
        "/system/proxy/",
        &[
            ("mode", "s"),
            ("use-same-proxy", "b"),
            ("autoconfig-url", "s"),
            ("ignore-hosts", "as"),
        ],
    )?;
    let mut budget = 256 * 1024;
    let mode = text(&root.value("mode"), &mut budget)?;
    let useSameProxy = flag(&root.value("use-same-proxy"))?;
    let autoConfigUrl = text(&root.value("autoconfig-url"), &mut budget)?;
    let bypass = root.value("ignore-hosts");
    if bypass.type_().as_str() != "as" || bypass.n_children() > 1024 {
        return Err(invalid(
            "GNOME proxy bypass array exceeds limit or has wrong type",
        ));
    }
    let mut bypassHosts = Vec::new();
    for index in 0..bypass.n_children() {
        bypassHosts.push(text(&bypass.child_value(index), &mut budget)?);
    }
    let mut servers = Vec::new();
    let mut httpAuthenticationEnabled = false;
    for (protocol, id, path) in [
        ("http", "org.gnome.system.proxy.http", "/system/proxy/http/"),
        (
            "https",
            "org.gnome.system.proxy.https",
            "/system/proxy/https/",
        ),
        ("ftp", "org.gnome.system.proxy.ftp", "/system/proxy/ftp/"),
        (
            "socks",
            "org.gnome.system.proxy.socks",
            "/system/proxy/socks/",
        ),
    ] {
        remaining(deadline)?;
        let keys = if protocol == "http" {
            vec![("host", "s"), ("port", "i"), ("use-authentication", "b")]
        } else {
            vec![("host", "s"), ("port", "i")]
        };
        let settings = open(source, backend, id, path, &keys)?;
        let host = text(&settings.value("host"), &mut budget)?;
        let port = settings
            .value("port")
            .get::<i32>()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| invalid("Invalid GNOME proxy port"))?;
        if protocol == "http" {
            httpAuthenticationEnabled = flag(&settings.value("use-authentication"))?;
        }
        servers.push(gnomeProxyServer {
            protocol,
            host,
            port,
        });
    }
    remaining(deadline)?;
    Ok(gnomeProxySettings {
        mode,
        useSameProxy,
        autoConfigUrl,
        bypassHosts,
        servers,
        httpAuthenticationEnabled,
    })
}
pub(crate) fn readGnomeProxyConfiguration(
    deadline: Instant,
) -> io::Result<nativeProxyConfiguration> {
    remaining(deadline)?;
    let source = SettingsSchemaSource::default().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "GNOME settings schema source unavailable",
        )
    })?;
    let settings = read(&source, None, deadline)?;
    Ok(nativeProxyConfiguration::gnomeGSettings { settings })
}
#[cfg(test)]
mod tests {
    use super::*;
    use gio::prelude::SettingsExtManual;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };
    #[allow(non_camel_case_types)]
    struct fixture(PathBuf);
    impl Drop for fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn schemas(xml: &str) -> (fixture, SettingsSchemaSource) {
        #[allow(non_upper_case_globals)]
        static nextId: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "unifinetGnome{}-{}",
            std::process::id(),
            nextId.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        let assets = fixture(path);
        std::fs::write(assets.0.join("test.gschema.xml"), xml).unwrap();
        let output = std::process::Command::new("glib-compile-schemas")
            .arg(&assets.0)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let source = SettingsSchemaSource::from_directory(&assets.0, None, false).unwrap();
        (assets, source)
    }
    fn timeout() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }
    fn settings(source: &SettingsSchemaSource, backend: &SettingsBackend, id: &str) -> Settings {
        Settings::new_full(&source.lookup(id, false).unwrap(), Some(backend), None)
    }
    #[test]
    fn nativeMemoryBackendKeepsRawFieldsWithoutCredentialSchemas() {
        let (_fixture, source) = schemas(include_str!("../../../tests/data/gnome.gschema.xml"));
        let backend = gio::memory_settings_backend_new();
        let root = settings(&source, &backend, "org.gnome.system.proxy");
        root.set_string("mode", "manual").unwrap();
        root.set_string("autoconfig-url", "https://pac.invalid/private")
            .unwrap();
        root.set_strv("ignore-hosts", ["bypass.invalid"]).unwrap();
        let http = settings(&source, &backend, "org.gnome.system.proxy.http");
        http.set_string("host", "proxy.invalid").unwrap();
        http.set_int("port", 8080).unwrap();
        http.set_boolean("use-authentication", true).unwrap();
        let result = read(&source, Some(&backend), timeout()).unwrap();
        assert_eq!(result.mode, "manual");
        assert_eq!(result.servers.len(), 4);
        assert_eq!(result.servers[0].host, "proxy.invalid");
        assert_eq!(result.servers[0].port, 8080);
        assert_eq!(result.servers[1].port, 0);
        assert!(result.httpAuthenticationEnabled);
        assert_eq!(result.bypassHosts, vec!["bypass.invalid"]);
        let debug = format!("{result:?}");
        for secret in ["proxy.invalid", "pac.invalid", "bypass.invalid"] {
            assert!(!debug.contains(secret));
        }
        for port in [-1, 65536] {
            http.set_int("port", port).unwrap();
            assert_eq!(
                read(&source, Some(&backend), timeout()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        http.set_int("port", 0).unwrap();
        http.set_string("host", &"x".repeat(65537)).unwrap();
        assert!(read(&source, Some(&backend), timeout()).is_err());
        http.set_string("host", "").unwrap();
        root.set_strv("ignore-hosts", vec!["x"; 1025]).unwrap();
        assert!(read(&source, Some(&backend), timeout()).is_err());
        let longHost = "x".repeat(65536);
        root.set_strv("ignore-hosts", vec![longHost.as_str(); 5])
            .unwrap();
        assert!(read(&source, Some(&backend), timeout()).is_err());
        assert_eq!(
            read(
                &source,
                Some(&backend),
                Instant::now() - Duration::from_secs(1)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut
        );
    }
    #[test]
    fn schemaAbsenceAndTypeMismatchFailBeforeFatalNativeCalls() {
        let xml = include_str!("../../../tests/data/gnome.gschema.xml");
        for (changed, kind) in [
            (
                xml.replace(
                    "org.gnome.system.proxy.https",
                    "org.gnome.system.proxy.absent",
                ),
                io::ErrorKind::Unsupported,
            ),
            (
                xml.replace("name=\"port\" type=\"i\"", "name=\"port\" type=\"u\""),
                io::ErrorKind::InvalidData,
            ),
            (
                xml.replace("/system/proxy/https/", "/wrong/"),
                io::ErrorKind::InvalidData,
            ),
        ] {
            let (_fixture, source) = schemas(&changed);
            let backend = gio::memory_settings_backend_new();
            assert_eq!(
                read(&source, Some(&backend), timeout()).unwrap_err().kind(),
                kind
            );
        }
    }
}
