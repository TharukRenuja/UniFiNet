#![cfg(feature = "localIpc")]
#![allow(non_snake_case, non_camel_case_types)]
use std::{io, path::Path, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unifinet::protocols::local::{connectLocal, inspectLocalPeer, localPeer};
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::{
        fs,
        os::unix::{ffi::OsStringExt, fs::DirBuilderExt},
        path::PathBuf,
    };
    use unifinet::protocols::local::UnixListener;
    struct fixtureDirectory(PathBuf);
    impl fixtureDirectory {
        fn create() -> Self {
            let path = Path::new("/tmp").join(format!(
                "unifinet-local-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn endpoint(&self) -> PathBuf {
            self.0
                .join(std::ffi::OsString::from_vec(b"endpoint-\xff".to_vec()))
        }
    }
    impl Drop for fixtureDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn nativeUidAdmissionRejectsAndListenerRemainsReusable() {
        use unifinet::protocols::local::acceptLocalUser;
        runtime().block_on(async {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = UnixListener::bind(&path).unwrap();
            let mut rejected = connectLocal(&path, Duration::from_secs(1)).await.unwrap();
            let uid = rejected.peer_cred().unwrap().uid();
            let otherUid = if uid == 0 { 1 } else { 0 };
            assert_eq!(
                acceptLocalUser(&listener, &[otherUid], Duration::from_secs(1))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            let mut byte = [0];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), rejected.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            for allowed in [vec![], vec![u32::MAX], vec![uid; 257]] {
                assert_eq!(
                    acceptLocalUser(&listener, &allowed, Duration::from_secs(1))
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            for timeout in [Duration::ZERO, Duration::MAX] {
                assert_eq!(
                    acceptLocalUser(&listener, &[uid], timeout)
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            assert_eq!(
                acceptLocalUser(&listener, &[uid], Duration::from_millis(20))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(20),
                    acceptLocalUser(&listener, &[uid], Duration::from_secs(1))
                )
                .await
                .is_err()
            );
            let mut admitted = connectLocal(&path, Duration::from_secs(1)).await.unwrap();
            let (mut server, peer) = acceptLocalUser(&listener, &[uid], Duration::from_secs(1))
                .await
                .unwrap();
            assert!(matches!(peer, localPeer::unixCredentials { userId, .. } if userId == uid));
            admitted.write_all(&[7]).await.unwrap();
            server.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [7]);
        });
    }
    #[test]
    fn nativePathAndByteExchange() {
        runtime().block_on(async {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = UnixListener::bind(&path).unwrap();
            let mut client = connectLocal(&path, Duration::from_secs(1)).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            for stream in [&client, &server] {
                let localPeer::unixCredentials {
                    userId,
                    groupId,
                    processId,
                } = inspectLocalPeer(stream).unwrap()
                else {
                    panic!("Wrong native peer basis");
                };
                let native = stream.peer_cred().unwrap();
                assert_eq!(userId, native.uid());
                assert_eq!(groupId, native.gid());
                #[cfg(target_os = "linux")]
                assert_eq!(processId, Some(std::process::id()));
                #[cfg(not(target_os = "linux"))]
                let _ = processId;
            }
            let mut data = [0; 4];
            assert!(
                tokio::time::timeout(Duration::from_millis(20), server.read(&mut data))
                    .await
                    .is_err()
            );
            client.write_all(b"ping").await.unwrap();
            server.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            server.write_all(b"pong").await.unwrap();
            client.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"pong");
            drop(client);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), server.read(&mut data))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            drop(server);
            drop(listener);
            // Listener ownership never implies permission to unlink a later endpoint.
            assert!(path.exists());
        });
    }
    #[test]
    fn invalidInputsDoNotConnectAndMissingEndpointStaysNative() {
        runtime().block_on(async {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = UnixListener::bind(&path).unwrap();
            for timeout in [Duration::ZERO, Duration::MAX] {
                assert_eq!(
                    connectLocal(&path, timeout).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            for path in [Path::new("relative"), Path::new(""), Path::new("/tmp/x\0y")] {
                assert_eq!(
                    connectLocal(path, Duration::from_secs(1))
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            drop(connectLocal(&path, Duration::from_secs(1)));
            assert!(
                tokio::time::timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err()
            );
            let error = connectLocal(&directory.0.join("absent"), Duration::from_secs(1))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            assert!(error.raw_os_error().is_some());
        });
    }
    struct childGuard(std::process::Child);
    impl Drop for childGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[test]
    fn peerEvidenceIgnoresClaimedMessageIdentity() {
        runtime().block_on(async {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = UnixListener::bind(&path).unwrap();
            let mut child = childGuard(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "unix::peerProcessFixture",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("unifinetLocalPeerFixture", &path)
                    .env("unifinetLocalParentPid", std::process::id().to_string())
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let (mut peer, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut claimedPid = [0; 4];
            tokio::time::timeout(Duration::from_secs(3), peer.read_exact(&mut claimedPid))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(u32::from_be_bytes(claimedPid), 0);
            let localPeer::unixCredentials {
                userId, processId, ..
            } = inspectLocalPeer(&peer).unwrap()
            else {
                panic!("Wrong peer basis");
            };
            use std::os::unix::fs::MetadataExt;
            assert_eq!(userId, std::fs::metadata(&directory.0).unwrap().uid());
            #[cfg(target_os = "linux")]
            assert_eq!(processId, Some(child.0.id()));
            #[cfg(not(target_os = "linux"))]
            let _ = processId;
            let beforeExit = inspectLocalPeer(&peer).unwrap();
            peer.write_all(&[7]).await.unwrap();
            assert!(child.0.wait().unwrap().success());
            assert_eq!(inspectLocalPeer(&peer).unwrap(), beforeExit);
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        });
    }
    #[test]
    #[ignore = "internal bounded child fixture; invoked by peer evidence test"]
    fn peerProcessFixture() {
        runtime().block_on(async {
            let path =
                std::env::var_os("unifinetLocalPeerFixture").expect("Fixture endpoint required");
            let mut stream = connectLocal(Path::new(&path), Duration::from_secs(3))
                .await
                .unwrap();
            let localPeer::unixCredentials { processId, .. } = inspectLocalPeer(&stream).unwrap()
            else {
                panic!("Wrong peer basis");
            };
            #[cfg(target_os = "linux")]
            assert_eq!(
                processId,
                Some(
                    std::env::var("unifinetLocalParentPid")
                        .unwrap()
                        .parse()
                        .unwrap()
                )
            );
            #[cfg(not(target_os = "linux"))]
            let _ = processId;
            // A forged message PID must never override credentials from the transport.
            stream.write_all(&0u32.to_be_bytes()).await.unwrap();
            let mut command = [0];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut command))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(command, [7]);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pendingConnectionDropsAndLateResultIsRejected() {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        let runtime = runtime();
        for cancel in [true, false] {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = {
                let _entered = runtime.enter();
                UnixListener::bind(&path).unwrap()
            };
            let mut attempt = Box::pin(connectLocal(&path, Duration::from_millis(30)));
            {
                let _entered = runtime.enter();
                assert!(
                    attempt
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            if cancel {
                drop(attempt);
            } else {
                std::thread::sleep(Duration::from_millis(50));
                assert_eq!(
                    runtime.block_on(attempt).unwrap_err().kind(),
                    io::ErrorKind::TimedOut
                );
            }
            runtime.block_on(async {
                let (mut peer, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
                        .await
                        .unwrap()
                        .unwrap(),
                    0
                );
            });
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use unifinet::protocols::local::named_pipe::ServerOptions;
    fn name() -> std::path::PathBuf {
        format!(
            r"\\.\pipe\unifinet-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
        .into()
    }
    #[test]
    fn nativePipeExchangeAndLocalNamespace() {
        runtime().block_on(async {
            let path = name();
            // Harmless byte fixture, not a production service ACL/authorization policy.
            let mut server = ServerOptions::new()
                .first_pipe_instance(true)
                .max_instances(1)
                .reject_remote_clients(true)
                .create(&path)
                .unwrap();
            let mut client = connectLocal(&path, Duration::from_secs(1)).await.unwrap();
            server.connect().await.unwrap();
            assert_eq!(
                inspectLocalPeer(&client).unwrap(),
                localPeer::windowsPipeServerProcess {
                    processId: std::process::id()
                }
            );
            assert_eq!(
                unifinet::protocols::local::inspectLocalClient(&server).unwrap(),
                localPeer::windowsPipeClientProcess {
                    processId: std::process::id()
                }
            );
            let busy = connectLocal(&path, Duration::from_secs(1))
                .await
                .unwrap_err();
            assert_eq!(
                busy.raw_os_error(),
                Some(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32)
            );
            client.write_all(b"ping").await.unwrap();
            let mut data = [0; 4];
            tokio::time::timeout(Duration::from_secs(1), server.read_exact(&mut data))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&data, b"ping");
            server.write_all(b"pong").await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut data))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&data, b"pong");
            for path in [r"\\remote\pipe\x", r"\\?\pipe\x", r"\\.\pipe\", "relative"] {
                assert_eq!(
                    connectLocal(Path::new(path), Duration::from_secs(1))
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            for timeout in [Duration::ZERO, Duration::MAX] {
                assert_eq!(
                    connectLocal(&path, timeout).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            let error = connectLocal(&name(), Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(error.raw_os_error().is_some());
        });
    }
}
