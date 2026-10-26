//! libnftables context with kernel-owned transient table; no subprocess command or persistent adoption.
#![allow(non_snake_case, non_camel_case_types)]
use crate::{control::firewall::subnetBlock, system::socketProtocol};
use serde_json::{Value, json};
use std::{
    ffi::{CString, c_char, c_void},
    fs,
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    ptr::NonNull,
    sync::Mutex,
};
#[link(name = "libnftables.so.1", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn nft_ctx_new(flags: u32) -> *mut c_void;
    fn nft_ctx_free(ctx: *mut c_void);
    fn nft_ctx_buffer_output(ctx: *mut c_void) -> i32;
    fn nft_ctx_buffer_error(ctx: *mut c_void) -> i32;
    fn nft_ctx_get_output_buffer(ctx: *mut c_void) -> *const c_char;
    fn nft_ctx_get_error_buffer(ctx: *mut c_void) -> *const c_char;
    fn nft_ctx_output_set_flags(ctx: *mut c_void, flags: u32);
    fn nft_ctx_clear_include_paths(ctx: *mut c_void);
    fn nft_run_cmd_from_buffer(ctx: *mut c_void, command: *const c_char) -> i32;
}
#[allow(non_upper_case_globals)]
static nativeLock: Mutex<()> = Mutex::new(());
struct nativeContext(NonNull<c_void>);
impl Drop for nativeContext {
    fn drop(&mut self) {
        let _guard = nativeLock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        unsafe {
            nft_ctx_free(self.0.as_ptr());
        }
    }
}
impl nativeContext {
    fn create() -> io::Result<Self> {
        let guard = nativeLock
            .lock()
            .map_err(|_| io::Error::other("Native firewall lock is poisoned"))?;
        let pointer = NonNull::new(unsafe { nft_ctx_new(0) })
            .ok_or_else(|| io::Error::other("Cannot create native firewall context"))?;
        let okay = unsafe {
            nft_ctx_buffer_output(pointer.as_ptr()) == 0
                && nft_ctx_buffer_error(pointer.as_ptr()) == 0
        };
        unsafe {
            nft_ctx_output_set_flags(pointer.as_ptr(), 16);
            nft_ctx_clear_include_paths(pointer.as_ptr());
        }
        if !okay {
            unsafe {
                nft_ctx_free(pointer.as_ptr());
            }
            return Err(io::Error::other(
                "Cannot buffer native firewall diagnostics",
            ));
        }
        drop(guard);
        Ok(Self(pointer))
    }
    fn run(&mut self, command: String) -> io::Result<()> {
        let bytes = command.into_bytes();
        if bytes.len() > 256 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Native firewall request exceeds resource bound",
            ));
        }
        let command = CString::new(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let _guard = nativeLock
            .lock()
            .map_err(|_| io::Error::other("Native firewall lock is poisoned"))?;
        let status = unsafe { nft_run_cmd_from_buffer(self.0.as_ptr(), command.as_ptr()) };
        let output = unsafe { nft_ctx_get_output_buffer(self.0.as_ptr()) };
        let error = unsafe { nft_ctx_get_error_buffer(self.0.as_ptr()) };
        let _ = output;
        if status != 0 {
            let message = if error.is_null() {
                "Native firewall rejected the batch".to_owned()
            } else {
                let length = unsafe { libc::strnlen(error, 16384) };
                if length == 0 {
                    "Native firewall rejected the batch without a diagnostic".to_owned()
                } else {
                    String::from_utf8_lossy(unsafe {
                        std::slice::from_raw_parts(error.cast::<u8>(), length)
                    })
                    .into_owned()
                }
            };
            return Err(io::Error::other(message));
        }
        Ok(())
    }
}
fn namespace() -> io::Result<(u64, u64)> {
    namespaceAt("/proc/thread-self/ns/net")
}
fn namespaceAt(path: &str) -> io::Result<(u64, u64)> {
    let file = fs::File::open(path)?;
    namespaceIdentity(&file)
}
fn namespaceIdentity(file: &fs::File) -> io::Result<(u64, u64)> {
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { info.assume_init() }.f_type as u64 != 0x6e736673 {
        // NSFS_MAGIC
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Network namespace identity is not from nsfs",
        ));
    }
    let info = file.metadata()?;
    Ok((info.dev(), info.ino()))
}
fn createCommands(table: &str) -> String {
    // Text grammar rejects unsupported owner flags instead of ignoring an unknown JSON table field.
    format!(
        "create table inet {table} {{ flags owner; }}; create chain inet {table} output {{ type filter hook output priority 0; policy accept; }}"
    )
}
fn replacement(table: &str, rules: &[subnetBlock]) -> Value {
    let mut commands =
        vec![json!({"flush":{"chain":{"family":"inet","table":table,"name":"output"}}})];
    for rule in rules {
        let ip = if rule.network.is_ipv4() { "ip" } else { "ip6" };
        let protocol = if rule.protocol == socketProtocol::tcp {
            "tcp"
        } else {
            "udp"
        };
        let hostPrefix = if rule.network.is_ipv4() { 32 } else { 128 };
        let destination = if rule.prefixLength == hostPrefix {
            json!(rule.network.to_string())
        } else {
            json!({"prefix":{"addr":rule.network.to_string(),"len":rule.prefixLength}})
        };
        commands.push(json!({"add":{"rule":{"family":"inet","table":table,"chain":"output","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":protocol}},
            {"match":{"op":"==","left":{"payload":{"protocol":ip,"field":"daddr"}},"right":destination}},
            {"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"dport"}},"right":rule.port}},
            {"drop":null}
        ]}}}));
    }
    json!({"nftables":commands})
}
fn uidReplacement(table: &str, uid: u32, rules: &[subnetBlock]) -> Value {
    let mut batch = replacement(table, rules);
    for command in batch["nftables"].as_array_mut().unwrap().iter_mut().skip(1) {
        command["add"]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .insert(
                0,
                json!({"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":uid}}),
            );
    }
    batch
}
fn cgroupLevel(path: &str) -> io::Result<u8> {
    let count = path.split('/').count();
    if path.is_empty()
        || path.len() > 2048
        || count > 255
        || path.split('/').any(|part| {
            part.is_empty()
                || part.len() > 255
                || part == "."
                || part == ".."
                || !part
                    .bytes()
                    .all(|value| value.is_ascii_alphanumeric() || b"._-:@".contains(&value))
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a bounded relative cgroupv2 path with simple ASCII components",
        ));
    }
    Ok(count as u8)
}
fn cgroupReplacement(
    table: &str,
    path: &str,
    level: u8,
    rules: &[subnetBlock],
) -> io::Result<String> {
    let mut command = format!("flush chain inet {table} output;");
    for rule in rules {
        let family = if rule.network.is_ipv4() { "ip" } else { "ip6" };
        let protocol = if rule.protocol == socketProtocol::tcp {
            "tcp"
        } else {
            "udp"
        };
        command.push_str(&format!(" add rule inet {table} output socket cgroupv2 level {level} \"{path}\" {family} daddr {}/{} {protocol} dport {} drop;", rule.network, rule.prefixLength, rule.port));
    }
    if command.len() > 256 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Cgroup rule batch exceeds resource bound",
        ));
    }
    Ok(command)
}
fn quotaReplacement(table: &str, rules: &[crate::control::firewall::endpointQuota]) -> Value {
    let selectors = rules
        .iter()
        .map(|r| subnetBlock::from(&r.endpoint))
        .collect::<Vec<_>>();
    let mut batch = replacement(table, &selectors);
    for (index, rule) in rules.iter().enumerate() {
        batch["nftables"][index + 1]["add"]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .insert(
                3,
                json!({"quota":{"val":rule.budgetBytes,"val_unit":"bytes","used":0,"inv":true}}),
            );
    }
    batch
}
pub(crate) struct nativeBlocker {
    context: Option<nativeContext>,
    table: String,
    namespace: (u64, u64),
    cgroupNamespace: Option<fs::File>,
}
impl nativeBlocker {
    pub(crate) fn create() -> io::Result<Self> {
        let identity = namespace()?;
        let mut random = [0u8; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let table = format!(
            "unifinet{}",
            random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        let mut context = nativeContext::create()?;
        context.run(createCommands(&table))?;
        if namespace()? != identity {
            return Err(io::Error::other(
                "Network namespace changed during firewall creation",
            ));
        }
        Ok(Self {
            context: Some(context),
            table,
            namespace: identity,
            cgroupNamespace: None,
        })
    }
    pub(crate) fn replace(&mut self, rules: &[subnetBlock]) -> io::Result<()> {
        self.replaceBatch(replacement(&self.table, rules))
    }
    pub(crate) fn replaceQuotas(
        &mut self,
        rules: &[crate::control::firewall::endpointQuota],
    ) -> io::Result<()> {
        self.replaceBatch(quotaReplacement(&self.table, rules))
    }
    pub(crate) fn replaceSocketUid(&mut self, uid: u32, rules: &[subnetBlock]) -> io::Result<()> {
        self.replaceBatch(uidReplacement(&self.table, uid, rules))
    }
    pub(crate) fn replaceSocketCgroup(
        &mut self,
        path: &str,
        rules: &[subnetBlock],
    ) -> io::Result<()> {
        let level = cgroupLevel(path)?;
        let command = cgroupReplacement(&self.table, path, level, rules)?;
        let current = fs::File::open("/proc/thread-self/ns/cgroup")?;
        let identity = namespaceIdentity(&current)?;
        if let Some(previous) = &self.cgroupNamespace {
            if namespaceIdentity(previous)? != identity {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Cgroup policy belongs to another cgroup namespace",
                ));
            }
        } else {
            self.cgroupNamespace = Some(current);
        }
        // Installed libnftables rejects cgroupv2 socket keys in JSON; all text inputs are bounded/validated.
        self.replaceCommand(command)
    }
    fn replaceBatch(&mut self, batch: Value) -> io::Result<()> {
        self.replaceCommand(batch.to_string())
    }
    fn replaceCommand(&mut self, command: String) -> io::Result<()> {
        if namespace()? != self.namespace {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Firewall context belongs to another network namespace",
            ));
        }
        let context = self.context.as_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Transient firewall controller was closed after a native failure",
            )
        })?;
        let result = context.run(command);
        if result.is_err() {
            self.context.take();
        }
        result
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn subnetJsonRetainsCanonicalFamilyAndPrefix() {
        for (network, prefix) in [
            ("192.0.2.0", 24),
            ("2001:db8::", 64),
            ("0.0.0.0", 0),
            ("::", 0),
        ] {
            let rule = subnetBlock {
                network: network.parse().unwrap(),
                prefixLength: prefix,
                port: 443,
                protocol: socketProtocol::tcp,
            };
            let command = replacement("unifinetTest", &[rule]);
            let expression = &command["nftables"][1]["add"]["rule"]["expr"][1]["match"];
            assert_eq!(
                expression["right"],
                json!({"prefix":{"addr":network,"len":prefix}})
            );
            assert_eq!(
                expression["left"]["payload"]["protocol"],
                if network.contains(':') { "ip6" } else { "ip" }
            );
        }
    }
    #[test]
    fn commandsCannotTargetUnrelatedRules() {
        let create = createCommands("unifinetTest");
        assert!(create.contains("flags owner;"));
        assert!(!create.contains("persist"));
        let rule = subnetBlock {
            prefixLength: 128,
            network: "::1".parse().unwrap(),
            port: 443,
            protocol: socketProtocol::tcp,
        };
        let replace = replacement("unifinetTest", &[rule]);
        assert!(replace["nftables"][0]["flush"].get("ruleset").is_none());
        assert_eq!(
            replace["nftables"][1]["add"]["rule"]["expr"][1]["match"]["right"],
            "::1"
        );
        assert!(replace.to_string().contains("unifinetTest"));
    }
}

#[cfg(test)]
mod quotaChecks {
    use super::*;
    #[test]
    fn quotaBeforeDrop() {
        let rule = crate::control::firewall::endpointQuota {
            endpoint: crate::control::firewall::endpointBlock {
                address: "::1".parse().unwrap(),
                port: 77,
                protocol: socketProtocol::udp,
            },
            budgetBytes: 1234,
        };
        let batch = quotaReplacement("test", &[rule]);
        let expr = &batch["nftables"][1]["add"]["rule"]["expr"];
        assert_eq!(
            expr[3],
            json!({"quota":{"val":1234,"val_unit":"bytes","used":0,"inv":true}})
        );
        assert_eq!(expr[4], json!({"drop":null}));
    }
}

#[cfg(test)]
mod uidChecks {
    use super::*;
    #[test]
    fn socketUidNarrowsExistingSelector() {
        let rule = subnetBlock {
            network: "127.0.0.1".parse().unwrap(),
            prefixLength: 32,
            port: 1,
            protocol: socketProtocol::udp,
        };
        let batch = uidReplacement("test", 1234, &[rule]);
        let expr = &batch["nftables"][1]["add"]["rule"]["expr"];
        assert_eq!(expr.as_array().unwrap().len(), 5);
        assert_eq!(expr[0]["match"]["left"]["meta"]["key"], "skuid");
        assert_eq!(expr[0]["match"]["right"], 1234);
        assert_eq!(expr[4], json!({"drop":null}));
    }
}

#[cfg(test)]
mod cgroupChecks {
    use super::*;
    #[test]
    fn boundedCgroupSelectorsCannotInjectNativeCommands() {
        assert_eq!(cgroupLevel("user.slice/user-1000.slice").unwrap(), 2);
        for path in [
            "",
            "/",
            "/user.slice",
            "user.slice/",
            "a//b",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "a\nflush ruleset",
            "a;flush ruleset",
            "a\"",
            "a\\b",
            "a b",
            "a*",
            "é",
        ] {
            assert_eq!(
                cgroupLevel(path).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(cgroupLevel(&"a".repeat(256)).is_err());
        assert!(cgroupLevel(&vec!["a"; 256].join("/")).is_err());
        let rules = [subnetBlock {
            network: "192.0.2.0".parse().unwrap(),
            prefixLength: 24,
            port: 443,
            protocol: socketProtocol::tcp,
        }];
        let command = cgroupReplacement("test", "user.slice", 1, &rules).unwrap();
        assert!(command.starts_with("flush chain inet test output;"));
        let longPath = vec!["a".repeat(250); 8].join("/");
        assert_eq!(cgroupLevel(&longPath).unwrap(), 8);
        assert_eq!(
            cgroupReplacement("test", &longPath, 8, &vec![rules[0].clone(); 256])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(command.contains(
            "socket cgroupv2 level 1 \"user.slice\" ip daddr 192.0.2.0/24 tcp dport 443 drop;"
        ));
    }
}
