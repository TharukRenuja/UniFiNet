#![cfg(feature = "interfaceControl")]
#![allow(non_snake_case)]
use std::{io, time::Duration};
use unifinet::control::interfaces::{interfaceMtuTarget, setInterfaceMtu};
#[test]
fn invalidInputsNeverDispatch() {
    for (timeout, index, mtu) in [
        (Duration::ZERO, 1, 1400),
        (Duration::MAX, 1, 1400),
        (Duration::from_secs(1), 0, 1400),
        (Duration::from_secs(1), u32::MAX, 1400),
        (Duration::from_secs(1), 1, 0),
    ] {
        assert_eq!(
            setInterfaceMtu(
                timeout,
                &interfaceMtuTarget::linuxLink {
                    interfaceIndex: index
                },
                mtu
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(not(target_os = "linux"))]
#[test]
fn foreignNativeScopeIsUnsupported() {
    assert_eq!(
        setInterfaceMtu(
            Duration::from_secs(1),
            &interfaceMtuTarget::linuxLink { interfaceIndex: 1 },
            1400
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "Explicit disposable user/network namespace only; changes no host interfaces"]
fn isolatedMtuRoundtrip() {
    assert_eq!(std::env::var("unifinetMtuProof").as_deref(), Ok("isolated"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let map = std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(|value| value.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(map.len(), 3);
    assert_eq!(map[0], 0);
    assert!(map[1] > 0);
    assert_eq!(map[2], 1);
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::path::PathBuf::from(std::env::var("unifinetMtuOriginalNet").unwrap())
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
        "link", "add", "mtua", "type", "veth", "peer", "name", "mtub",
    ]);
    let before = row("mtua");
    let peer = row("mtub");
    let index = unsafe { libc::if_nametoindex(c"mtua".as_ptr()) };
    assert!(index > 0);
    let target = interfaceMtuTarget::linuxLink {
        interfaceIndex: index,
    };
    let receipt = setInterfaceMtu(Duration::from_secs(2), &target, 1400).unwrap();
    assert_eq!(receipt.target, target);
    assert_eq!(receipt.requestedMtuBytes, 1400);
    let after = row("mtua");
    assert_eq!(after["mtu"], 1400);
    for field in ["flags", "address", "ifname", "operstate"] {
        assert_eq!(after[field], before[field]);
    }
    assert_eq!(row("mtub")["mtu"], peer["mtu"]);
    setInterfaceMtu(
        Duration::from_secs(2),
        &target,
        before["mtu"].as_u64().unwrap() as u32,
    )
    .unwrap();
    assert_eq!(row("mtua")["mtu"], before["mtu"]);
    for (target, mtu) in [
        (&target, u32::MAX),
        (
            &interfaceMtuTarget::linuxLink {
                interfaceIndex: i32::MAX as u32,
            },
            1400,
        ),
    ] {
        let error = setInterfaceMtu(Duration::from_secs(2), target, mtu).unwrap_err();
        let native = error
            .get_ref()
            .unwrap()
            .downcast_ref::<unifinet::control::interfaces::interfaceMtuError>()
            .unwrap();
        assert!(native.submissionAttempted);
        assert!(!native.nativeAcknowledged);
        assert!(native.nativeOsError.is_some());
    }
    assert_eq!(row("mtua")["mtu"], before["mtu"]);
    ip(&["link", "del", "mtua"]);
}

#[test]
fn nativeTargetValidationAndForeignScopes() {
    use unifinet::system::addressFamily;
    let invalid = [
        interfaceMtuTarget::windowsIpInterface {
            interfaceLuid: 0,
            family: addressFamily::ipv4,
        },
        interfaceMtuTarget::macosLink {
            interfaceName: "".into(),
        },
        interfaceMtuTarget::macosLink {
            interfaceName: "x".repeat(16),
        },
        interfaceMtuTarget::macosLink {
            interfaceName: "en\0x".into(),
        },
    ];
    for target in invalid {
        assert_eq!(
            setInterfaceMtu(Duration::from_secs(1), &target, 1400)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    #[cfg(not(windows))]
    assert_eq!(
        setInterfaceMtu(
            Duration::from_secs(1),
            &interfaceMtuTarget::windowsIpInterface {
                interfaceLuid: 1,
                family: addressFamily::ipv4
            },
            1400
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
    #[cfg(not(target_os = "macos"))]
    assert_eq!(
        setInterfaceMtu(
            Duration::from_secs(1),
            &interfaceMtuTarget::macosLink {
                interfaceName: "en0".into()
            },
            1400
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::Unsupported
    );
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
#[ignore = "Explicit dedicated virtual-interface MTU change/restore; read reports/mtu.md first"]
fn nativeMtuRoundtrip() {
    assert_eq!(
        std::env::var("unifinetMtuProof").as_deref(),
        Ok("dedicated")
    );
    let requested: u32 = std::env::var("unifinetMtuBytes").unwrap().parse().unwrap();
    assert!(requested > 0);
    #[cfg(windows)]
    fn current(target: &interfaceMtuTarget) -> io::Result<u32> {
        use std::{mem::MaybeUninit, ptr};
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::{GetIpInterfaceEntry, MIB_IPINTERFACE_ROW},
            Networking::WinSock::{AF_INET, AF_INET6},
        };
        let interfaceMtuTarget::windowsIpInterface {
            interfaceLuid,
            family,
        } = target
        else {
            unreachable!()
        };
        let mut storage = MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
        let row = storage.as_mut_ptr();
        unsafe {
            ptr::addr_of_mut!((*row).InterfaceLuid.Value).write(*interfaceLuid);
            ptr::addr_of_mut!((*row).Family).write(
                if *family == unifinet::system::addressFamily::ipv4 {
                    AF_INET
                } else {
                    AF_INET6
                },
            );
        }
        let status = unsafe { GetIpInterfaceEntry(row) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(unsafe { ptr::addr_of!((*row).NlMtu).read() })
    }
    #[cfg(target_os = "macos")]
    fn current(target: &interfaceMtuTarget) -> io::Result<u32> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let interfaceMtuTarget::macosLink { interfaceName } = target else {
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
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFMTU, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        u32::try_from(unsafe { request.ifr_ifru.ifru_mtu })
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid native MTU"))
    }
    #[cfg(windows)]
    let target = interfaceMtuTarget::windowsIpInterface {
        interfaceLuid: std::env::var("unifinetMtuLuid").unwrap().parse().unwrap(),
        family: match std::env::var("unifinetMtuFamily").unwrap().as_str() {
            "ipv4" => unifinet::system::addressFamily::ipv4,
            "ipv6" => unifinet::system::addressFamily::ipv6,
            _ => panic!("explicit ipv4/ipv6 family required"),
        },
    };
    #[cfg(target_os = "macos")]
    let target = interfaceMtuTarget::macosLink {
        interfaceName: std::env::var("unifinetMtuInterface").unwrap(),
    };
    let original = current(&target).unwrap();
    eprintln!("Original MTU bytes: {original}; requested MTU bytes: {requested}");
    assert_ne!(
        requested, original,
        "choose a different valid MTU for the dedicated interface"
    );
    let changed = setInterfaceMtu(Duration::from_secs(5), &target, requested);
    let observed = current(&target);
    // Restore even after an indeterminate submission error, before making any assertion.
    let restored = setInterfaceMtu(Duration::from_secs(5), &target, original);
    assert!(
        restored.is_ok(),
        "RESTORATION FAILED: restore the recorded original MTU manually before using this interface"
    );
    assert_eq!(current(&target).unwrap(), original);
    changed.unwrap();
    assert_eq!(observed.unwrap(), requested);
}
