//! Local WFP dynamic-session endpoint blocks. No persistent objects, elevation or policy enumeration.
#![allow(non_snake_case, non_camel_case_types)]
use crate::{control::firewall::subnetBlock, system::socketProtocol};
use std::{
    ffi::c_void,
    io,
    net::IpAddr,
    ptr::{self, NonNull},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_NO_TOKEN},
    NetworkManagement::WindowsFilteringPlatform::*,
    Security::TOKEN_QUERY,
    System::{
        Rpc::RPC_C_AUTHN_WINNT,
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};
fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
pub(super) fn requireNonImpersonated() -> io::Result<()> {
    let mut token = ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } != 0 {
        unsafe {
            CloseHandle(token);
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Native network controller must not run under thread impersonation",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_NO_TOKEN as i32) {
        Ok(())
    } else {
        Err(error)
    }
}
struct engine(NonNull<c_void>);
impl Drop for engine {
    fn drop(&mut self) {
        // RPC rundown also closes the dynamic session if explicit closure cannot communicate with BFE.
        unsafe {
            FwpmEngineClose0(self.0.as_ptr());
        }
    }
}
#[cfg(test)]
fn withFilter(
    rule: &subnetBlock,
    action: impl FnOnce(&FWPM_FILTER0) -> io::Result<u64>,
) -> io::Result<u64> {
    withScopedFilter(rule, None, action)
}
#[cfg(test)]
fn withScopedFilter(
    rule: &subnetBlock,
    application: Option<&super::application::windowsApplicationIdentity>,
    action: impl FnOnce(&FWPM_FILTER0) -> io::Result<u64>,
) -> io::Result<u64> {
    withDirectionalFilter(rule, application, false, action)
}
fn withDirectionalFilter(
    rule: &subnetBlock,
    application: Option<&super::application::windowsApplicationIdentity>,
    inbound: bool,
    action: impl FnOnce(&FWPM_FILTER0) -> io::Result<u64>,
) -> io::Result<u64> {
    let mut address6 = FWP_BYTE_ARRAY16::default();
    let mut prefix4 = FWP_V4_ADDR_AND_MASK::default();
    let mut prefix6 = FWP_V6_ADDR_AND_MASK::default();

    let address = match rule.network {
        IpAddr::V4(address) if rule.prefixLength < 32 => {
            prefix4.addr = u32::from_be_bytes(address.octets());
            prefix4.mask = if rule.prefixLength == 0 {
                0
            } else {
                u32::MAX << (32 - rule.prefixLength)
            };
            FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut prefix4,
                },
            }
        }
        IpAddr::V6(address) if rule.prefixLength < 128 => {
            prefix6.addr = address.octets();
            prefix6.prefixLength = rule.prefixLength;
            FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut prefix6,
                },
            }
        }
        IpAddr::V4(address) => FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: u32::from_be_bytes(address.octets()),
            },
        },
        IpAddr::V6(address) => {
            address6.byteArray16 = address.octets();
            FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_ARRAY16_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteArray16: &mut address6,
                },
            }
        }
    };
    let mut conditions = vec![
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: address,
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: if inbound {
                FWPM_CONDITION_IP_LOCAL_PORT
            } else {
                FWPM_CONDITION_IP_REMOTE_PORT
            },
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: rule.port },
            },
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint8: match rule.protocol {
                        socketProtocol::tcp => 6,
                        socketProtocol::udp => 17,
                    },
                },
            },
        },
    ];
    let mut appBlob = FWP_BYTE_BLOB::default();
    if let Some(application) = application {
        appBlob.size = application.bytes.len() as u32;
        appBlob.data = application.bytes.as_ptr().cast_mut();
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: &mut appBlob,
                },
            },
        });
    }
    let mut name: Vec<u16> = "unifinet temporary endpoint block"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut filter = FWPM_FILTER0::default();
    filter.displayData.name = name.as_mut_ptr();
    filter.layerKey = match (inbound, rule.network.is_ipv4()) {
        (true, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        (true, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        (false, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        (false, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
    filter.weight.r#type = FWP_EMPTY;
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = conditions.as_mut_ptr();
    filter.action.r#type = FWP_ACTION_BLOCK;
    // Zero filterKey requests a fresh BFE-generated GUID; no foreign filter is adopted.
    action(&filter)
}
pub(crate) struct nativeBlocker {
    engine: Option<engine>,
    filters: Vec<u64>,
}
impl nativeBlocker {
    pub(crate) fn create() -> io::Result<Self> {
        requireNonImpersonated()?;
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 1000,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        })?;
        let handle =
            NonNull::new(handle).ok_or_else(|| io::Error::other("WFP returned a null session"))?;
        Ok(Self {
            engine: Some(engine(handle)),
            filters: Vec::new(),
        })
    }
    pub(crate) fn replace(&mut self, rules: &[subnetBlock]) -> io::Result<()> {
        self.replaceScoped(rules, None, false)
    }
    pub(crate) fn replaceApplication(
        &mut self,
        rules: &[subnetBlock],
        application: &super::application::windowsApplicationIdentity,
    ) -> io::Result<()> {
        self.replaceScoped(rules, Some(application), false)
    }
    pub(crate) fn replaceInbound(&mut self, rules: &[subnetBlock]) -> io::Result<()> {
        self.replaceScoped(rules, None, true)
    }
    fn replaceScoped(
        &mut self,
        rules: &[subnetBlock],
        application: Option<&super::application::windowsApplicationIdentity>,
        inbound: bool,
    ) -> io::Result<()> {
        requireNonImpersonated()?;
        let handle = self
            .engine
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Transient firewall controller was closed after a native failure",
                )
            })?
            .0
            .as_ptr();
        let result = (|| {
            check(unsafe { FwpmTransactionBegin0(handle, 0) })?;
            for id in &self.filters {
                check(unsafe { FwpmFilterDeleteById0(handle, *id) })?;
            }
            let mut filters = Vec::with_capacity(rules.len());
            for rule in rules {
                filters.push(withDirectionalFilter(
                    rule,
                    application,
                    inbound,
                    |filter| {
                        let mut id = 0;
                        check(unsafe { FwpmFilterAdd0(handle, filter, ptr::null_mut(), &mut id) })?;
                        Ok(id)
                    },
                )?);
            }
            check(unsafe { FwpmTransactionCommit0(handle) })?;
            self.filters = filters;
            Ok(())
        })();
        if result.is_err() {
            unsafe {
                FwpmTransactionAbort0(handle);
            }
            self.engine.take();
            self.filters.clear();
        }
        result
    }
}
#[cfg(test)]
mod checks {
    use super::*;
    trait guidNumber {
        fn number(self) -> u128;
    }
    impl guidNumber for windows_sys::core::GUID {
        fn number(self) -> u128 {
            ((self.data1 as u128) << 96)
                | ((self.data2 as u128) << 80)
                | ((self.data3 as u128) << 64)
                | u64::from_be_bytes(self.data4) as u128
        }
    }
    #[test]
    fn inboundLayerKeepsRemoteAddressAndUsesLocalPort() {
        for ipv6 in [false, true] {
            let rule = subnetBlock {
                network: if ipv6 { "2001:db8::" } else { "192.0.2.0" }
                    .parse()
                    .unwrap(),
                prefixLength: if ipv6 { 64 } else { 24 },
                port: 443,
                protocol: socketProtocol::tcp,
            };
            withDirectionalFilter(&rule, None, true, |filter| {
                assert_eq!(
                    filter.layerKey.number(),
                    if ipv6 {
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
                    } else {
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
                    }
                    .number()
                );
                let conditions = unsafe {
                    std::slice::from_raw_parts(
                        filter.filterCondition,
                        filter.numFilterConditions as usize,
                    )
                };
                assert_eq!(conditions.len(), 3);
                assert_eq!(
                    conditions[0].fieldKey.number(),
                    FWPM_CONDITION_IP_REMOTE_ADDRESS.number()
                );
                assert_eq!(
                    conditions[1].fieldKey.number(),
                    FWPM_CONDITION_IP_LOCAL_PORT.number()
                );
                assert_eq!(
                    unsafe { conditions[1].conditionValue.Anonymous.uint16 },
                    443
                );
                assert_eq!(filter.action.r#type, FWP_ACTION_BLOCK);
                Ok(0)
            })
            .unwrap();
        }
    }
    #[test]
    fn subnetSelectorsUseHostOrderMasksAndNativeIpv6Prefix() {
        for (network, prefix) in [
            ("192.0.2.0", 24),
            ("0.0.0.0", 0),
            ("2001:db8::", 64),
            ("::", 0),
        ] {
            let rule = subnetBlock {
                network: network.parse().unwrap(),
                prefixLength: prefix,
                port: 443,
                protocol: socketProtocol::tcp,
            };
            withFilter(&rule, |filter| {
                let condition = unsafe { &*filter.filterCondition };
                assert_eq!(condition.matchType, FWP_MATCH_EQUAL);
                match rule.network {
                    IpAddr::V4(address) => {
                        assert_eq!(condition.conditionValue.r#type, FWP_V4_ADDR_MASK);
                        let mask = unsafe { &*condition.conditionValue.Anonymous.v4AddrMask };
                        assert_eq!(mask.addr, u32::from_be_bytes(address.octets()));
                        assert_eq!(mask.mask, if prefix == 0 { 0 } else { 0xffffff00 });
                    }
                    IpAddr::V6(address) => {
                        assert_eq!(condition.conditionValue.r#type, FWP_V6_ADDR_MASK);
                        let mask = unsafe { &*condition.conditionValue.Anonymous.v6AddrMask };
                        assert_eq!(mask.addr, address.octets());
                        assert_eq!(mask.prefixLength, prefix);
                    }
                }
                Ok(1)
            })
            .unwrap();
        }
    }
    #[test]
    fn nativeSelectorsHaveExactTypesAndNoPersistentFlags() {
        for (address, protocol) in [
            ("127.0.0.2", socketProtocol::tcp),
            ("2001:db8::1234", socketProtocol::udp),
        ] {
            let rule = subnetBlock {
                prefixLength: if address.contains(':') { 128 } else { 32 },
                network: address.parse().unwrap(),
                port: 443,
                protocol,
            };
            withFilter(&rule, |filter| {
                assert_eq!(filter.flags, 0);
                assert_eq!(filter.filterKey.number(), 0);
                assert_eq!(
                    filter.subLayerKey.number(),
                    FWPM_SUBLAYER_UNIVERSAL.number()
                );
                assert_eq!(
                    filter.layerKey.number(),
                    if rule.network.is_ipv4() {
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4
                    } else {
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6
                    }
                    .number()
                );
                assert_eq!(filter.action.r#type, FWP_ACTION_BLOCK);
                assert_eq!(filter.weight.r#type, FWP_EMPTY);
                assert!(filter.providerKey.is_null());
                assert_eq!(filter.numFilterConditions, 3);
                let conditions = unsafe { std::slice::from_raw_parts(filter.filterCondition, 3) };
                for value in conditions {
                    assert_eq!(value.matchType, FWP_MATCH_EQUAL);
                }
                assert_eq!(
                    conditions[0].fieldKey.number(),
                    FWPM_CONDITION_IP_REMOTE_ADDRESS.number()
                );
                assert_eq!(
                    conditions[1].fieldKey.number(),
                    FWPM_CONDITION_IP_REMOTE_PORT.number()
                );
                assert_eq!(
                    conditions[2].fieldKey.number(),
                    FWPM_CONDITION_IP_PROTOCOL.number()
                );
                assert_eq!(conditions[1].conditionValue.r#type, FWP_UINT16);
                assert_eq!(
                    unsafe { conditions[1].conditionValue.Anonymous.uint16 },
                    443
                );
                assert_eq!(conditions[2].conditionValue.r#type, FWP_UINT8);
                assert_eq!(
                    unsafe { conditions[2].conditionValue.Anonymous.uint8 },
                    if protocol == socketProtocol::tcp {
                        6
                    } else {
                        17
                    }
                );
                match rule.network {
                    IpAddr::V4(_) => {
                        assert_eq!(conditions[0].conditionValue.r#type, FWP_UINT32);
                        assert_eq!(
                            unsafe { conditions[0].conditionValue.Anonymous.uint32 },
                            0x7f000002
                        );
                    }
                    IpAddr::V6(address) => {
                        assert_eq!(conditions[0].conditionValue.r#type, FWP_BYTE_ARRAY16_TYPE);
                        assert_eq!(
                            unsafe {
                                (*conditions[0].conditionValue.Anonymous.byteArray16).byteArray16
                            },
                            address.octets()
                        );
                    }
                }
                Ok(0)
            })
            .unwrap();
        }
    }
    #[test]
    fn nativeErrorCodeIsRetained() {
        check(0).unwrap();
        assert_eq!(
            check(0x80320009).unwrap_err().raw_os_error(),
            Some(0x80320009u32 as i32)
        );
    }
}

#[cfg(test)]
mod applicationChecks {
    use super::*;
    #[test]
    fn appConditionNarrowsExistingSelectors() {
        let identity = super::super::application::windowsApplicationIdentity {
            bytes: vec![1, 2, 3, 4],
        };
        let rule = subnetBlock {
            network: "127.0.0.1".parse().unwrap(),
            prefixLength: 32,
            port: 443,
            protocol: socketProtocol::tcp,
        };
        withScopedFilter(&rule, Some(&identity), |filter| {
            assert_eq!(filter.numFilterConditions, 4);
            let conditions = unsafe { std::slice::from_raw_parts(filter.filterCondition, 4) };
            assert_eq!(
                conditions[3].fieldKey.data1,
                FWPM_CONDITION_ALE_APP_ID.data1
            );
            assert_eq!(conditions[3].conditionValue.r#type, FWP_BYTE_BLOB_TYPE);
            let blob = unsafe { &*conditions[3].conditionValue.Anonymous.byteBlob };
            assert_eq!(
                unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) },
                identity.bytes
            );
            Ok(1)
        })
        .unwrap();
    }
}
