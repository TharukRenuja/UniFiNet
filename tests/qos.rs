#![cfg(all(feature = "queueControl", windows))]
#![allow(non_snake_case)]
use std::net::UdpSocket;
use unifinet::control::queues::shapeWindowsUdp;
#[test]
fn invalidRateAndUnconnectedSocket() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        shapeWindowsUdp(&socket, 0).err().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert!(shapeWindowsUdp(&socket, 8000).is_err());
}
#[test]
#[ignore = "Explicit Windows qWAVE native flow test; service/policy availability required"]
fn nativeUdpLifecycle() {
    assert_eq!(
        std::env::var("unifinetQosProof").as_deref(),
        Ok("localFlow")
    );
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(receiver.local_addr().unwrap()).unwrap();
    let mut shaper = shapeWindowsUdp(&sender, 128000).unwrap();
    sender.send(&[7; 64]).unwrap();
    receiver
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut bytes = [0; 128];
    assert_eq!(receiver.recv(&mut bytes).unwrap(), 64);
    shaper.finish().unwrap();
    shaper.finish().unwrap();
}

#[test]
#[ignore = "Explicit Windows qWAVE TCP flow test; native service/policy required"]
fn nativeTcpLifecycle() {
    assert_eq!(
        std::env::var("unifinetQosProof").as_deref(),
        Ok("localFlow")
    );
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut receiver, _) = listener.accept().unwrap();
    let mut shaper = unifinet::control::queues::shapeWindowsTcp(&sender, 128000).unwrap();
    // Send through a borrowed shared stream so the shaping lifetime stays anchored.
    (&sender).write_all(&[7; 64]).unwrap();
    receiver
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut bytes = [0; 64];
    receiver.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [7; 64]);
    shaper.finish().unwrap();
}
