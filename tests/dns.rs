#![cfg(feature = "dns")]
#![allow(non_snake_case)]
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    thread,
    time::{Duration, Instant},
};
use unifinet::protocols::dns::{
    self,
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    net::NetError,
    proto::{
        op::{Message, ResponseCode},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, AAAA, MX, TXT},
        },
    },
};

fn timeout() -> Duration {
    Duration::from_secs(3)
}
fn config(address: SocketAddr, tcp: bool) -> ResolverConfig {
    let mut udp = ConnectionConfig::udp();
    udp.port = address.port();
    let mut connections = vec![udp];
    if tcp {
        let mut stream = ConnectionConfig::tcp();
        stream.port = address.port();
        connections.push(stream);
    }
    ResolverConfig::from_name_servers(vec![NameServerConfig::new(address.ip(), true, connections)])
}
fn answer(request: &Message) -> Message {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.authoritative = true;
    response.queries = request.queries.clone();
    response.edns = request.edns.clone();
    let query = &request.queries[0];
    if query
        .name()
        .to_string()
        .eq_ignore_ascii_case("missing.example.")
    {
        response.metadata.response_code = ResponseCode::NXDomain;
    } else {
        let data = match query.query_type() {
            RecordType::A => RData::A(A("192.0.2.123".parse().unwrap())),
            RecordType::AAAA => RData::AAAA(AAAA("2001:db8::123".parse().unwrap())),
            RecordType::MX => RData::MX(MX::new(10, Name::from_ascii("mail.example.").unwrap())),
            RecordType::TXT => RData::TXT(TXT::new(vec!["test-only".into()])),
            other => panic!("unexpected query: {other}"),
        };
        response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
    }
    response
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn acceptBounded(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_read_timeout(Some(timeout())).unwrap();
                stream.set_write_timeout(Some(timeout())).unwrap();
                return stream;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < timeout() =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(error) => panic!("bounded accept: {error}"),
        }
    }
}
#[test]
fn typedRecordsAndNegativeAnswers() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(timeout())).unwrap();
    let address = socket.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut bytes = [0; 4096];
        for index in 0..5 {
            let (length, peer) = socket.recv_from(&mut bytes).unwrap();
            let request = Message::from_vec(&bytes[..length]).unwrap();
            let response = answer(&request);
            if index == 0 {
                let mut forged = response.clone();
                forged.metadata.id = forged.metadata.id.wrapping_add(1);
                forged.answers.clear();
                forged.add_answer(Record::from_rdata(
                    request.queries[0].name().clone(),
                    60,
                    RData::A(A("203.0.113.99".parse().unwrap())),
                ));
                socket.send_to(&forged.to_vec().unwrap(), peer).unwrap();
            }
            socket.send_to(&response.to_vec().unwrap(), peer).unwrap();
        }
    });
    runtime().block_on(async {
        let resolver = dns::createResolver(config(address, false), timeout()).unwrap();
        for recordType in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::MX,
            RecordType::TXT,
        ] {
            let lookup = dns::queryRecords(
                &resolver,
                Name::from_ascii("test.example.").unwrap(),
                recordType,
                timeout(),
            )
            .await
            .unwrap();
            assert_eq!(lookup.answers().len(), 1);
            let record = &lookup.answers()[0];
            assert_eq!(record.record_type(), recordType);
            assert!(record.ttl <= 60);
            if recordType == RecordType::A {
                assert_eq!(&record.data, &RData::A(A("192.0.2.123".parse().unwrap())));
            }
        }
        let error = dns::queryRecords(
            &resolver,
            Name::from_ascii("missing.example.").unwrap(),
            RecordType::A,
            timeout(),
        )
        .await
        .unwrap_err();
        assert!(error.is_nx_domain());
    });
    server.join().unwrap();
}
#[test]
fn truncatedUdpFallsBackToTcp() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(timeout())).unwrap();
    let address = socket.local_addr().unwrap();
    let listener = TcpListener::bind(address).unwrap();
    let server = thread::spawn(move || {
        let mut bytes = [0; 4096];
        let (length, peer) = socket.recv_from(&mut bytes).unwrap();
        let request = Message::from_vec(&bytes[..length]).unwrap();
        let mut response = answer(&request);
        response.answers.clear();
        response.metadata.truncation = true;
        socket.send_to(&response.to_vec().unwrap(), peer).unwrap();
        let mut stream = acceptBounded(listener);
        let mut prefix = [0; 2];
        stream.read_exact(&mut prefix).unwrap();
        let mut bytes = vec![0; u16::from_be_bytes(prefix) as usize];
        stream.read_exact(&mut bytes).unwrap();
        let request = Message::from_vec(&bytes).unwrap();
        let bytes = answer(&request).to_vec().unwrap();
        stream
            .write_all(&(bytes.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&bytes).unwrap();
    });
    runtime().block_on(async {
        let resolver = dns::createResolver(config(address, true), timeout()).unwrap();
        let lookup = dns::queryRecords(
            &resolver,
            Name::from_ascii("test.example.").unwrap(),
            RecordType::TXT,
            timeout(),
        )
        .await
        .unwrap();
        assert_eq!(lookup.answers()[0].record_type(), RecordType::TXT);
    });
    server.join().unwrap();
}
#[test]
fn overallDeadlineAndInvalidInputs() {
    let silentServer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = silentServer.local_addr().unwrap();
    runtime().block_on(async {
        assert!(dns::createResolver(ResolverConfig::from_name_servers(vec![]), timeout()).is_err());
        assert!(dns::createResolver(config(address, false), Duration::ZERO).is_err());
        assert!(dns::createResolver(config(address, false), Duration::MAX).is_err());
        let resolver = dns::createResolver(config(address, false), timeout()).unwrap();
        assert!(
            dns::queryRecords(
                &resolver,
                Name::from_ascii("relative").unwrap(),
                RecordType::A,
                timeout()
            )
            .await
            .is_err()
        );
        assert!(
            dns::queryRecords(
                &resolver,
                Name::from_ascii("test.example.").unwrap(),
                RecordType::A,
                Duration::ZERO
            )
            .await
            .is_err()
        );
        let start = Instant::now();
        let error = dns::queryRecords(
            &resolver,
            Name::from_ascii("test.example.").unwrap(),
            RecordType::A,
            Duration::from_millis(30),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, NetError::Timeout));
        assert!(start.elapsed() < Duration::from_secs(1));
    });
}

#[test]
fn nativeRequestTimeoutDoesNotRetry() {
    let silentServer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = silentServer.local_addr().unwrap();
    runtime().block_on(async {
        let resolver =
            dns::createResolver(config(address, false), Duration::from_millis(30)).unwrap();
        let result = dns::queryRecords(
            &resolver,
            Name::from_ascii("test.example.").unwrap(),
            RecordType::A,
            Duration::from_millis(500),
        )
        .await;
        assert!(matches!(result, Err(NetError::Timeout)));
    });
    silentServer.set_nonblocking(true).unwrap();
    let mut bytes = [0; 4096];
    silentServer.recv_from(&mut bytes).unwrap();
    assert_eq!(
        silentServer.recv_from(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
