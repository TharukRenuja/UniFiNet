#![cfg(feature = "interfaceControl")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::control::interfaces::{
    interfaceAdminState, interfaceLinkTarget, setInterfaceAdminState,
};
#[test]
fn invalidTargetsAndBudgetsNeverDispatch() {
    let invalid = [
        interfaceLinkTarget::linuxLink { interfaceIndex: 0 },
        interfaceLinkTarget::linuxLink {
            interfaceIndex: u32::MAX,
        },
        interfaceLinkTarget::windowsLink { interfaceIndex: 0 },
        interfaceLinkTarget::macosLink {
            interfaceName: "".into(),
        },
        interfaceLinkTarget::macosLink {
            interfaceName: "x".repeat(16),
        },
        interfaceLinkTarget::macosLink {
            interfaceName: "en\0x".into(),
        },
    ];
    for target in invalid {
        assert_eq!(
            setInterfaceAdminState(Duration::from_secs(1), &target, interfaceAdminState::up)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert_eq!(
            setInterfaceAdminState(
                timeout,
                &interfaceLinkTarget::linuxLink { interfaceIndex: 1 },
                interfaceAdminState::down
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[test]
fn foreignScopesStayUnsupported() {
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        setInterfaceAdminState(
            Duration::from_secs(1),
            &interfaceLinkTarget::linuxLink { interfaceIndex: 1 },
            interfaceAdminState::up
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
    #[cfg(not(windows))]
    assert_eq!(
        setInterfaceAdminState(
            Duration::from_secs(1),
            &interfaceLinkTarget::windowsLink { interfaceIndex: 1 },
            interfaceAdminState::up
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
    #[cfg(not(target_os = "macos"))]
    assert_eq!(
        setInterfaceAdminState(
            Duration::from_secs(1),
            &interfaceLinkTarget::macosLink {
                interfaceName: "en0".into()
            },
            interfaceAdminState::up
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit disposable user/network namespace only; changes no host interface"]
fn isolatedAdminRoundtrip() {
    assert_eq!(
        std::env::var("unifinetLinkProof").as_deref(),
        Ok("isolated")
    );
    let map = std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(|value| value.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(map.len(), 3);
    assert_eq!(map[0], 0);
    assert!(map[1] > 0);
    assert_eq!(map[2], 1);
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var("unifinetLinkOriginalNet").unwrap())
    );
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(20));
        std::process::exit(124);
    });
    fn ip(args: &[&str]) -> Vec<u8> {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "disposable namespace ip operation failed"
        );
        output.stdout
    }
    fn row(name: &str) -> serde_json::Value {
        let rows: serde_json::Value =
            serde_json::from_slice(&ip(&["-j", "link", "show", "dev", name])).unwrap();
        rows[0].clone()
    }
    ip(&[
        "link", "add", "linka", "type", "veth", "peer", "name", "linkb",
    ]);
    let before = row("linka");
    let index = unsafe { libc::if_nametoindex(c"linka".as_ptr()) };
    assert!(index > 0);
    let target = interfaceLinkTarget::linuxLink {
        interfaceIndex: index,
    };
    for state in [interfaceAdminState::up, interfaceAdminState::down] {
        let receipt = setInterfaceAdminState(Duration::from_secs(2), &target, state).unwrap();
        assert_eq!(receipt.target, target);
        assert_eq!(receipt.requestedState, state);
        let after = row("linka");
        assert_eq!(
            after["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|flag| flag == "UP"),
            state == interfaceAdminState::up
        );
        for field in ["mtu", "address", "ifname"] {
            assert_eq!(after[field], before[field]);
        }
        assert!(
            !row("linkb")["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|flag| flag == "UP")
        );
    }
    let error = setInterfaceAdminState(
        Duration::from_secs(2),
        &interfaceLinkTarget::linuxLink {
            interfaceIndex: i32::MAX as u32,
        },
        interfaceAdminState::up,
    )
    .unwrap_err();
    let detail = error
        .get_ref()
        .unwrap()
        .downcast_ref::<unifinet::control::interfaces::interfaceChangeError>()
        .unwrap();
    assert!(detail.submissionAttempted);
    assert!(!detail.nativeAcknowledged);
    assert!(detail.nativeOsError.is_some());
    ip(&["link", "del", "linka"]);
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
#[ignore = "Explicit dedicated virtual-interface up/down/restore; read reports/link-control.md"]
fn nativeAdminRoundtrip() {
    assert_eq!(
        std::env::var("unifinetLinkProof").as_deref(),
        Ok("dedicated")
    );
    #[cfg(windows)]
    let target = interfaceLinkTarget::windowsLink {
        interfaceIndex: std::env::var("unifinetLinkIndex").unwrap().parse().unwrap(),
    };
    #[cfg(target_os = "macos")]
    let target = interfaceLinkTarget::macosLink {
        interfaceName: std::env::var("unifinetLinkInterface").unwrap(),
    };
    #[cfg(windows)]
    fn current(target: &interfaceLinkTarget) -> io::Result<interfaceAdminState> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetIfEntry, MIB_IF_ADMIN_STATUS_DOWN, MIB_IF_ADMIN_STATUS_UP, MIB_IFROW,
        };
        let interfaceLinkTarget::windowsLink { interfaceIndex } = target else {
            unreachable!()
        };
        let mut row = MIB_IFROW::default();
        row.dwIndex = *interfaceIndex;
        let status = unsafe { GetIfEntry(&mut row) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        match row.dwAdminStatus {
            MIB_IF_ADMIN_STATUS_UP => Ok(interfaceAdminState::up),
            MIB_IF_ADMIN_STATUS_DOWN => Ok(interfaceAdminState::down),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Only explicit native up/down states are supported",
            )),
        }
    }
    #[cfg(target_os = "macos")]
    fn current(target: &interfaceLinkTarget) -> io::Result<interfaceAdminState> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let interfaceLinkTarget::macosLink { interfaceName } = target else {
            unreachable!()
        };
        assert!(
            !interfaceName.is_empty()
                && interfaceName.len() < 16
                && !interfaceName.as_bytes().contains(&0)
        );
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (slot, byte) in request.ifr_name.iter_mut().zip(interfaceName.bytes()) {
            *slot = byte as libc::c_char;
        }
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(
            if unsafe { request.ifr_ifru.ifru_flags } & libc::IFF_UP as i16 != 0 {
                interfaceAdminState::up
            } else {
                interfaceAdminState::down
            },
        )
    }
    let original = current(&target).unwrap();
    eprintln!("Original administrative state: {original:?}");
    let changedState = if original == interfaceAdminState::up {
        interfaceAdminState::down
    } else {
        interfaceAdminState::up
    };
    let changed = setInterfaceAdminState(Duration::from_secs(5), &target, changedState);
    let observed = current(&target);
    // Explicit test restoration runs even if native submission outcome is indeterminate.
    let restored = setInterfaceAdminState(Duration::from_secs(5), &target, original);
    assert!(
        restored.is_ok(),
        "RESTORATION FAILED: restore the recorded administrative state manually"
    );
    assert_eq!(current(&target).unwrap(), original);
    changed.unwrap();
    assert_eq!(observed.unwrap(), changedState);
}
