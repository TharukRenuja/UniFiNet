#![cfg(all(feature = "firewall", windows))]
#![allow(non_snake_case)]
use std::{
    net::{TcpListener, TcpStream},
    time::Duration,
};
use unifinet::{
    control::firewall::{createTransientBlocker, resolveWindowsApplication, subnetBlock},
    system::socketProtocol,
};
#[test]
#[ignore = "Explicit privileged Windows transient loopback application-filter proof"]
fn nativeApplicationFilter() {
    assert_eq!(
        std::env::var("unifinetApplicationProof").as_deref(),
        Ok("localFilter")
    );
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(15));
        std::process::exit(124);
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let baseline = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
    let accepted = listener.accept().unwrap();
    drop((baseline, accepted));
    let application = resolveWindowsApplication(&std::env::current_exe().unwrap()).unwrap();
    let mut controller = createTransientBlocker().unwrap();
    let rule = subnetBlock {
        network: address.ip(),
        prefixLength: 32,
        port: address.port(),
        protocol: socketProtocol::tcp,
    };
    controller
        .replaceForWindowsApplication(&application, &[rule])
        .unwrap();
    let error = TcpStream::connect_timeout(&address, Duration::from_millis(500)).unwrap_err();
    assert!(
        matches!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::TimedOut
        ),
        "Unexpected native error: {error}"
    );
    controller
        .replaceForWindowsApplication(&application, &[])
        .unwrap();
    let restored = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
    let accepted = listener.accept().unwrap();
    drop((restored, accepted));
}
