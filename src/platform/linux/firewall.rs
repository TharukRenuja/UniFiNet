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
            // 16 == NFT_CTX_OUTPUT_JSON (1<<4) in libnftables 1.1.6 nftables.h: JSON read enable.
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
        self.execute(command, false).map(|_| ())
    }
    /// Runs one bounded native command and returns a bounded copy of its output buffer.
    /// libnftables builds its entire native output in library-allocated memory before this
    /// bound applies; only the 1MiB readback copy happens after the native allocation.
    fn read(&mut self, command: String) -> io::Result<String> {
        self.execute(command, true)
    }
    fn execute(&mut self, command: String, copyOutput: bool) -> io::Result<String> {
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
        let error = unsafe { nft_ctx_get_error_buffer(self.0.as_ptr()) };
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
        if !copyOutput {
            return Ok(String::new());
        }
        let output = unsafe { nft_ctx_get_output_buffer(self.0.as_ptr()) };
        if output.is_null() {
            return Ok(String::new());
        }
        let length = unsafe { libc::strnlen(output, 1024 * 1024) };
        if length == 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native firewall readback exceeds the 1MiB bounded-copy limit",
            ));
        }
        let bytes = unsafe { std::slice::from_raw_parts(output.cast::<u8>(), length) };
        String::from_utf8(bytes.to_vec()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Native firewall readback was not valid UTF-8",
            )
        })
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
    createWithHook(table, "output")
}
fn createWithHook(table: &str, hook: &str) -> String {
    // Text grammar rejects unsupported owner flags instead of ignoring an unknown JSON table field.
    format!(
        "create table inet {table} {{ flags owner; }}; create chain inet {table} {hook} {{ type filter hook {hook} priority 0; policy accept; }}"
    )
}
fn replacement(table: &str, rules: &[subnetBlock]) -> Value {
    directionalReplacement(table, rules, false)
}
fn directionalReplacement(table: &str, rules: &[subnetBlock], inbound: bool) -> Value {
    let chain = if inbound { "input" } else { "output" };
    let addressField = if inbound { "saddr" } else { "daddr" };
    let mut commands =
        vec![json!({"flush":{"chain":{"family":"inet","table":table,"name":chain}}})];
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
        commands.push(json!({"add":{"rule":{"family":"inet","table":table,"chain":chain,"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":protocol}},
            {"match":{"op":"==","left":{"payload":{"protocol":ip,"field":addressField}},"right":destination}},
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
fn leaseReplacement(table: &str, lease: &crate::control::quotaLedger::quotaLease) -> Value {
    let selectors = lease
        .rows()
        .iter()
        .map(|row| subnetBlock::from(row.endpoint()))
        .collect::<Vec<_>>();
    let mut batch = replacement(table, &selectors);
    for (index, row) in lease.rows().iter().enumerate() {
        if row.allowanceBytes() != 0 {
            batch["nftables"][index + 1]["add"]["rule"]["expr"].as_array_mut().unwrap().insert(3,
                json!({"quota":{"val":row.allowanceBytes(),"val_unit":"bytes","used":0,"inv":true}}));
        }
    }
    batch
}
fn quotaUnitBytes(unit: &str) -> io::Result<u64> {
    match unit {
        "bytes" => Ok(1),
        "kbytes" => Ok(1024),
        "mbytes" => Ok(1024 * 1024),
        "gbytes" => Ok(1024 * 1024 * 1024),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported native quota unit",
        )),
    }
}
/// Reads one quota byte field in native units, checked for type, bound and overflow.
/// A missing `used` means zero (native grammar default); `val` must always be present.
fn quotaFieldBytes(object: &Value, name: &str, missingIsZero: bool) -> io::Result<u64> {
    let amount = match object.get(name) {
        Some(value) => value
            .as_u64()
            .ok_or_else(|| quotaInvalid("Invalid native quota number"))?,
        None if missingIsZero => 0,
        None => return Err(quotaInvalid("Missing native quota number")),
    };
    let unit = match object.get(format!("{name}_unit")) {
        Some(value) => quotaUnitBytes(
            value
                .as_str()
                .ok_or_else(|| quotaInvalid("Invalid native quota unit"))?,
        )?,
        None => 1,
    };
    amount
        .checked_mul(unit)
        .ok_or_else(|| quotaInvalid("Native quota byte count overflowed"))
}
fn quotaInvalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
/// Native readback grammar (read/verified against the 1.1.6 JSON output sample): the
/// separate meta l4proto match is omitted and the packet protocol appears in the two
/// payload matches; exact host addresses stay plain strings (quota endpoints are always
/// host-width, so the prefix object form never applies here).
fn quotaReadbackSelectors(rule: &subnetBlock) -> Vec<Value> {
    let ip = if rule.network.is_ipv4() { "ip" } else { "ip6" };
    let protocol = match rule.protocol {
        socketProtocol::tcp => "tcp",
        _ => "udp",
    };
    vec![
        json!({"match":{"op":"==","left":{"payload":{"protocol":ip,"field":"daddr"}},"right":rule.network.to_string()}}),
        json!({"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"dport"}},"right":rule.port}}),
    ]
}
/// Parses a `list table` readback strictly against the retained expected quotas.
/// Every rule must sit on the controller's own table/chain in install order with the
/// exact quotaReplacement selectors, budget and drop; unexpected, missing, extra,
/// reordered or changed quota rules fail. Missing `used` reads as zero only because
/// that is the native grammar default; zeros are never inferred from absent statements.
/// Errors stay short and never reproduce the whole native table.
fn parseQuotaUsages(
    raw: &str,
    table: &str,
    expected: &[crate::control::firewall::endpointQuota],
) -> io::Result<Vec<crate::control::firewall::quotaUsage>> {
    let document: Value = serde_json::from_str(raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Native firewall readback was not valid JSON",
        )
    })?;
    let entries = document
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Native firewall readback had an unexpected top-level layout",
            )
        })?;
    let mut rules = Vec::new();
    let mut tableSeen = false;
    let mut chainSeen = false;
    for entry in entries {
        let object = entry
            .as_object()
            .filter(|object| object.len() == 1)
            .ok_or_else(|| quotaInvalid("Invalid native firewall object"))?;
        if let Some(value) = object.get("table") {
            if tableSeen || value["family"] != "inet" || value["name"] != table {
                return Err(quotaInvalid("Native firewall table identity changed"));
            }
            tableSeen = true;
        } else if let Some(value) = object.get("chain") {
            if chainSeen
                || value["family"] != "inet"
                || value["table"] != table
                || value["name"] != "output"
                || value["type"] != "filter"
                || value["hook"] != "output"
                || value["prio"] != 0
                || value["policy"] != "accept"
            {
                return Err(quotaInvalid("Native firewall output chain changed"));
            }
            chainSeen = true;
        } else if let Some(rule) = object.get("rule") {
            if rule["family"] != "inet" || rule["table"] != table || rule["chain"] != "output" {
                return Err(quotaInvalid("Native firewall rule scope changed"));
            }
            rules.push(rule);
        } else if !object.contains_key("metainfo") {
            return Err(quotaInvalid("Unexpected native firewall object"));
        }
    }
    if !tableSeen || !chainSeen {
        return Err(quotaInvalid("Native firewall table or chain missing"));
    }
    if rules.len() != expected.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Native firewall readback rule count does not match retained quota rules",
        ));
    }
    let mut usages = Vec::new();
    for (rule, quota) in rules.iter().zip(expected) {
        let expression = rule.get("expr").and_then(Value::as_array).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Native firewall readback rule had no expressions",
            )
        })?;
        let selectors = quotaReadbackSelectors(&subnetBlock::from(&quota.endpoint));
        if expression.len() != selectors.len() + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native firewall readback rule statements changed",
            ));
        }
        for (index, expectedExpression) in selectors.iter().enumerate() {
            if expression[index] != *expectedExpression {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Native firewall readback rule selectors changed",
                ));
            }
        }
        let native = expression[selectors.len()]
            .get("quota")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Native firewall readback quota statement is missing",
                )
            })?;
        if native.keys().any(|name| {
            !matches!(
                name.as_str(),
                "val" | "val_unit" | "used" | "used_unit" | "inv"
            )
        }) {
            return Err(quotaInvalid("Unknown native quota field"));
        }
        if native.get("inv") != Some(&json!(true)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native firewall readback quota inversion flag changed",
            ));
        }
        let readBudget = quotaFieldBytes(&Value::Object(native.clone()), "val", false)?;
        if readBudget != quota.budgetBytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native firewall readback quota budget changed",
            ));
        }
        let usedBytes = quotaFieldBytes(&Value::Object(native.clone()), "used", true)?;
        if expression.last() != Some(&json!({"drop": null})) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Native firewall readback rule verdict changed",
            ));
        }
        usages.push(crate::control::firewall::quotaUsage {
            endpoint: quota.endpoint.clone(),
            budgetBytes: quota.budgetBytes,
            usedBytes,
        });
    }
    Ok(usages)
}
pub(crate) struct nativeBlocker {
    context: Option<nativeContext>,
    table: String,
    namespace: (u64, u64),
    cgroupNamespace: Option<fs::File>,
    /// Retained from the last successful quota replacement; any successful non-quota
    /// replacement clears it. Readback rejects native rules that no longer match.
    quotas: Vec<crate::control::firewall::endpointQuota>,
    quotaMode: bool,
}
impl nativeBlocker {
    pub(crate) fn create() -> io::Result<Self> {
        Self::createOnHook("output")
    }
    pub(crate) fn createInbound() -> io::Result<Self> {
        Self::createOnHook("input")
    }
    fn createOnHook(hook: &str) -> io::Result<Self> {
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
        context.run(if hook == "output" {
            createCommands(&table)
        } else {
            createWithHook(&table, hook)
        })?;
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
            quotas: Vec::new(),
            quotaMode: true,
        })
    }
    pub(crate) fn replaceInbound(&mut self, rules: &[subnetBlock]) -> io::Result<()> {
        self.replaceBatch(directionalReplacement(&self.table, rules, true))
    }
    pub(crate) fn replace(&mut self, rules: &[subnetBlock]) -> io::Result<()> {
        let result = self.replaceBatch(replacement(&self.table, rules));
        if result.is_ok() {
            self.quotas.clear();
            self.quotaMode = rules.is_empty();
        }
        result
    }
    pub(crate) fn replaceQuotas(
        &mut self,
        rules: &[crate::control::firewall::endpointQuota],
    ) -> io::Result<()> {
        let result = self.replaceBatch(quotaReplacement(&self.table, rules));
        // Every successful quota replacement resets native consumption counters.
        if result.is_ok() {
            self.quotas = rules.to_vec();
            self.quotaMode = true;
        }
        result
    }
    pub(crate) fn replaceLease(
        &mut self,
        lease: &crate::control::quotaLedger::quotaLease,
    ) -> io::Result<()> {
        self.replaceBatch(leaseReplacement(&self.table, lease))?;
        self.quotas.clear();
        self.quotaMode = false;
        Ok(())
    }
    pub(crate) fn listQuotas(&mut self) -> io::Result<Vec<crate::control::firewall::quotaUsage>> {
        if namespace()? != self.namespace {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Firewall context belongs to another network namespace",
            ));
        }
        if self.context.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Transient firewall controller was closed after a native failure",
            ));
        }
        if !self.quotaMode {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Current controller policy mode has no quota counters",
            ));
        }
        // Read-only: unlike failing replacement batches, a native read failure does not
        // close the controller or release kernel blocks; diagnostics are retained above.
        let raw = self
            .context
            .as_mut()
            .unwrap()
            .read(format!("list table inet {}", self.table))?;
        parseQuotaUsages(&raw, &self.table, &self.quotas)
    }
    pub(crate) fn replaceSocketUid(&mut self, uid: u32, rules: &[subnetBlock]) -> io::Result<()> {
        let result = self.replaceBatch(uidReplacement(&self.table, uid, rules));
        if result.is_ok() {
            self.quotas.clear();
            self.quotaMode = rules.is_empty();
        }
        result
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
        let result = self.replaceCommand(command);
        if result.is_ok() {
            self.quotas.clear();
            self.quotaMode = rules.is_empty();
        }
        result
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
    fn inboundUsesDedicatedInputChainSourceAndLocalPort() {
        assert!(createWithHook("test", "input").contains("input { type filter hook input"));
        let rule = subnetBlock {
            network: "192.0.2.0".parse().unwrap(),
            prefixLength: 24,
            port: 443,
            protocol: socketProtocol::tcp,
        };
        let batch = directionalReplacement("test", &[rule], true);
        assert_eq!(batch["nftables"][0]["flush"]["chain"]["name"], "input");
        let row = &batch["nftables"][1]["add"]["rule"];
        assert_eq!(row["chain"], "input");
        assert_eq!(row["expr"][1]["match"]["left"]["payload"]["field"], "saddr");
        assert_eq!(row["expr"][2]["match"]["left"]["payload"]["field"], "dport");
        assert_eq!(row["expr"][2]["match"]["right"], 443);
    }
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
mod quotaReadbackChecks {
    use super::*;

    fn endpoint(port: u16) -> crate::control::firewall::endpointQuota {
        crate::control::firewall::endpointQuota {
            endpoint: crate::control::firewall::endpointBlock {
                address: "127.0.0.1".parse().unwrap(),
                port,
                protocol: socketProtocol::udp,
            },
            budgetBytes: 2048,
        }
    }

    /// Mirrors the verified native 1.1.6 `list table` JSON output shape.
    fn nativeDocument(quota: Value) -> String {
        json!({"nftables":[
            {"metainfo":{"version":"1.1.6","json_schema_version":1}},
            {"table":{"family":"inet","name":"quotaProof","handle":1}},
            {"chain":{"family":"inet","table":"quotaProof","name":"output","handle":1,"type":"filter","hook":"output","prio":0,"policy":"accept"}},
            {"rule":{"family":"inet","table":"quotaProof","chain":"output","handle":4,"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.1"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":45678}},
                {"quota":quota},
                {"drop":null}
            ]}}
        ]}).to_string()
    }

    fn parseDocument(
        quota: Value,
        expected: &[crate::control::firewall::endpointQuota],
    ) -> io::Result<Vec<crate::control::firewall::quotaUsage>> {
        parseQuotaUsages(&nativeDocument(quota), "quotaProof", expected)
    }

    #[test]
    fn missingUsedDefaultsToZeroAndNativeUnitsConvertBackToBytes() {
        let expected = [endpoint(45678)];
        let usage = |quota| parseDocument(quota, &expected).unwrap().pop().unwrap();
        let missing = usage(json!({"val":2048,"val_unit":"bytes","inv":true}));
        assert_eq!(missing.budgetBytes, 2048);
        assert_eq!(missing.usedBytes, 0);
        let kbytes = usage(json!({"val":2,"val_unit":"kbytes","inv":true}));
        assert_eq!(kbytes, missing);
        let advanced =
            usage(json!({"val":2,"val_unit":"kbytes","used":512,"used_unit":"bytes","inv":true}));
        assert_eq!(advanced.usedBytes, 512);
        let mut large = endpoint(45678);
        large.budgetBytes = 1024 * 1024;
        let megabytes = parseDocument(
            json!({"val":1,"val_unit":"mbytes","used":2,"used_unit":"kbytes","inv":true}),
            &[large.clone()],
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!(megabytes.budgetBytes, 1024 * 1024);
        assert_eq!(megabytes.usedBytes, 2048);
        large.budgetBytes = 1024 * 1024 * 1024;
        let gigabytes = parseDocument(json!({"val":1,"val_unit":"gbytes","inv":true}), &[large])
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(gigabytes.budgetBytes, 1024 * 1024 * 1024);
    }

    #[test]
    fn changedBudgetUnknownUnitAndOverflowAreRejected() {
        let expected = [endpoint(45678)];
        let cases = [
            (
                json!({"val":1024,"val_unit":"bytes","inv":true}),
                io::ErrorKind::InvalidData,
            ), // budget changed
            (
                json!({"val":2048,"val_unit":"tbytes","inv":true}),
                io::ErrorKind::InvalidData,
            ),
            (json!({"val":2048}), io::ErrorKind::InvalidData),
            (
                json!({"val":u64::MAX / 1024 + 1,"val_unit":"mbytes","inv":true}),
                io::ErrorKind::InvalidData,
            ),
        ];
        for (quota, errorKind) in cases {
            assert_eq!(
                parseDocument(quota, &expected).unwrap_err().kind(),
                errorKind
            );
        }
    }

    #[test]
    fn unexpectedMissingOrChangedRulesFailInsteadOfInferredZeros() {
        let expected = [endpoint(45678)];
        let wrongCount = json!({"nftables":[
            {"metainfo":{"version":"1.1.6"}}
        ]})
        .to_string();
        assert_eq!(
            parseQuotaUsages(&wrongCount, "quotaProof", &expected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        // A quota rule replaced by a counter must fail, never read as used zero.
        let replaced = nativeDocument(json!({"counter":{"packets":0,"bytes":0}}));
        assert_eq!(
            parseQuotaUsages(&replaced, "quotaProof", &expected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let changedScope = json!({"nftables":[
            {"rule":{"family":"ip","table":"quotaProof","chain":"output","expr":[]}}
        ]})
        .to_string();
        assert_eq!(
            parseQuotaUsages(&changedScope, "quotaProof", &expected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let changedSelector = json!({"nftables":[
            {"rule":{"family":"inet","table":"quotaProof","chain":"output","expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.2"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":45678}},
                {"quota":{"val":2,"val_unit":"kbytes","inv":true}},
                {"drop":null}
            ]}}
        ]}).to_string();
        assert_eq!(
            parseQuotaUsages(&changedSelector, "quotaProof", &expected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn defaultByteUnitsAndUnknownFieldsAreExplicit() {
        let expected = [endpoint(45678)];
        let usage = parseDocument(json!({"val":2048,"used":100,"inv":true}), &expected).unwrap();
        assert_eq!(usage[0].usedBytes, 100);
        assert!(
            parseDocument(
                json!({"val":2048,"used":100,"inv":true,"unknown":1}),
                &expected
            )
            .is_err()
        );
        assert!(
            parseDocument(
                json!({"val":2048,"used_unit":"invalid","inv":true}),
                &expected
            )
            .is_err()
        );
        assert!(parseQuotaUsages("{\"nftables\":[]}", "quotaProof", &[]).is_err());
    }

    #[test]
    fn emptyRetainedPolicyStillRequiresALiveEmptyTableRead() {
        let emptyTable = json!({"nftables":[
            {"metainfo":{"version":"1.1.6","json_schema_version":1}},
            {"table":{"family":"inet","name":"quotaProof","handle":1}},
            {"chain":{"family":"inet","table":"quotaProof","name":"output","handle":1,"type":"filter","hook":"output","prio":0,"policy":"accept"}}
        ]}).to_string();
        assert!(
            parseQuotaUsages(&emptyTable, "quotaProof", &[])
                .unwrap()
                .is_empty()
        );
        let leftover = nativeDocument(json!({"val":2048,"val_unit":"bytes","inv":true}));
        assert_eq!(
            parseQuotaUsages(&leftover, "quotaProof", &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[cfg(test)]
mod quotaChecks {
    use super::*;
    #[test]
    fn zeroLeaseSelectorsRemainUnconditionalDrops() {
        use crate::control::{
            firewall::{endpointBlock, endpointQuota},
            quotaLedger::quotaLedger,
        };
        let rows = [77, 78].map(|port| endpointQuota {
            endpoint: endpointBlock {
                address: "::1".parse().unwrap(),
                port,
                protocol: socketProtocol::udp,
            },
            budgetBytes: 100,
        });
        let (_, lease) = quotaLedger::new([1; 16], 1, &rows)
            .unwrap()
            .reserve(0, 20)
            .unwrap();
        let batch = leaseReplacement("test", &lease);
        let commands = batch["nftables"].as_array().unwrap();
        assert_eq!(commands.len(), 3);
        let positive = &commands[1]["add"]["rule"]["expr"];
        assert_eq!(positive[3]["quota"]["val"], 20);
        assert_eq!(positive[4], json!({"drop":null}));
        let zero = commands[2]["add"]["rule"]["expr"].as_array().unwrap();
        assert_eq!(zero.len(), 4);
        assert_eq!(zero[2]["match"]["right"], 78);
        assert_eq!(zero[3], json!({"drop":null}));
    }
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
