#![cfg(all(target_os = "linux", feature = "routeInfo", feature = "packetInfo"))]
#![allow(non_snake_case)]
use std::{
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::Command,
    time::{Duration, Instant},
};
use unifinet::{
    observe::packet::{decodePacket, packetFormat},
    system::routes::{lookupRouteWithSelectors, routeLookupSelectors},
};
fn run(args: &[&str]) {
    let output = Command::new("ip").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn index(name: &str) -> u32 {
    unsafe { libc::if_nametoindex(std::ffi::CString::new(name).unwrap().as_ptr()) }
}
fn packetSocket(name: &str, protocol: u16) -> OwnedFd {
    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            i32::from(protocol.to_be()),
        )
    };
    assert!(raw >= 0, "{}", std::io::Error::last_os_error());
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = protocol.to_be();
    address.sll_ifindex = index(name) as i32;
    assert!(address.sll_ifindex > 0);
    assert_eq!(
        unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        },
        0
    );
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    assert_eq!(
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            )
        },
        0
    );
    socket
}
#[test]
#[ignore = "Explicit fresh mapped-user/network namespace only; synthetic raw forwarding traffic"]
fn isolatedForwarding() {
    assert_eq!(
        std::env::var("unifinetInterfaceRouteProof").as_deref(),
        Ok("isolated")
    );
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
        std::path::PathBuf::from(std::env::var("unifinetInterfaceRouteOriginalNet").unwrap())
    );
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(25));
        std::process::exit(124);
    });
    run(&["link", "set", "lo", "up"]);
    run(&[
        "link", "add", "ufin", "type", "veth", "peer", "name", "ufsender",
    ]);
    run(&[
        "link",
        "add",
        "ufout",
        "type",
        "veth",
        "peer",
        "name",
        "ufreceiver",
    ]);
    for (name, mac) in [
        ("ufsender", "02:00:00:00:00:01"),
        ("ufin", "02:00:00:00:00:02"),
        ("ufout", "02:00:00:00:00:03"),
        ("ufreceiver", "02:00:00:00:00:04"),
    ] {
        run(&["link", "set", name, "address", mac]);
        run(&["link", "set", name, "up"]);
    }
    run(&["addr", "add", "192.0.2.1/24", "dev", "ufin"]);
    run(&["addr", "add", "198.51.100.1/24", "dev", "ufout"]);
    run(&[
        "-6",
        "addr",
        "add",
        "2001:db8:1::1/64",
        "dev",
        "ufin",
        "nodad",
    ]);
    run(&[
        "-6",
        "addr",
        "add",
        "2001:db8:2::1/64",
        "dev",
        "ufout",
        "nodad",
    ]);
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
    for flag in ["-4", "-6"] {
        // AF_PACKET sees the delivered frame before this rule prevents recirculation.
        run(&[
            flag,
            "rule",
            "add",
            "priority",
            "900",
            "iif",
            "ufreceiver",
            "blackhole",
        ]);
    }
    for ipv6 in [false, true] {
        let source: std::net::IpAddr = if ipv6 { "2001:db8:1::2" } else { "192.0.2.2" }
            .parse()
            .unwrap();
        let destination: std::net::IpAddr = if ipv6 {
            "2001:db8:2::2"
        } else {
            "198.51.100.2"
        }
        .parse()
        .unwrap();
        let flag = if ipv6 { "-6" } else { "-4" };
        run(&[
            flag,
            "neigh",
            "replace",
            &destination.to_string(),
            "lladdr",
            "02:00:00:00:00:04",
            "nud",
            "permanent",
            "dev",
            "ufout",
        ]);
        let route = lookupRouteWithSelectors(
            destination,
            routeLookupSelectors {
                sourceAddress: Some(source),
                ingressInterfaceIndex: Some(index("ufin")),
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            route.route.directNextHop.unwrap().interfaceIndex,
            Some(index("ufout"))
        );
        let receiver = packetSocket("ufreceiver", if ipv6 { 0x86dd } else { 0x0800 });
        let sender = packetSocket("ufsender", if ipv6 { 0x86dd } else { 0x0800 });
        let builder = if ipv6 {
            etherparse::PacketBuilder::ipv6(
                "2001:db8:1::2"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
                "2001:db8:2::2"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
                64,
            )
        } else {
            etherparse::PacketBuilder::ipv4([192, 0, 2, 2], [198, 51, 100, 2], 64)
        };
        let mut ip = Vec::new();
        builder
            .udp(1000, 443)
            .write(&mut ip, b"unifinet-forwarding-fixture")
            .unwrap();
        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
        frame.extend_from_slice(&(if ipv6 { 0x86ddu16 } else { 0x0800u16 }).to_be_bytes());
        frame.extend_from_slice(&ip);
        assert_eq!(
            unsafe { libc::send(sender.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) },
            frame.len() as isize
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut received = [0u8; 2048];
        let mut found = false;
        for _ in 0..64 {
            assert!(Instant::now() < deadline, "Forwarded fixture not observed");
            let length = unsafe {
                libc::recv(
                    receiver.as_raw_fd(),
                    received.as_mut_ptr().cast(),
                    received.len(),
                    0,
                )
            };
            assert!(length > 0, "{}", std::io::Error::last_os_error());
            let bytes = &received[..length as usize];
            let Ok(metadata) = decodePacket(packetFormat::ethernet, bytes) else {
                continue;
            };
            if metadata.sourceAddress != source
                || metadata.destinationAddress != destination
                || metadata.ipProtocol != 17
                || metadata.sourcePort != Some(1000)
                || metadata.destinationPort != Some(443)
            {
                continue;
            }
            assert_eq!(&bytes[..6], &[2, 0, 0, 0, 0, 4]);
            assert_eq!(&bytes[6..12], &[2, 0, 0, 0, 0, 3]);
            assert_eq!(bytes[if ipv6 { 21 } else { 22 }], 63);
            let transport = if ipv6 { 54 } else { 34 };
            assert_eq!(&bytes[transport..], &frame[transport..]);
            if !ipv6 {
                let header = etherparse::Ipv4HeaderSlice::from_slice(&bytes[14..]).unwrap();
                assert_eq!(
                    header.header_checksum(),
                    header.to_header().calc_header_checksum()
                );
            }
            found = true;
            break;
        }
        assert!(found, "Forwarded fixture not observed within record limit");
    }
    for flag in ["-4", "-6"] {
        run(&[flag, "rule", "del", "priority", "900"]);
    }
    run(&["link", "del", "ufin"]);
    run(&["link", "del", "ufout"]);
    for name in ["ufin", "ufsender", "ufout", "ufreceiver"] {
        assert_eq!(index(name), 0);
    }
}
