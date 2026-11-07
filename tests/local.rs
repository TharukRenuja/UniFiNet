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
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
    use unifinet::protocols::local::UnixListener;
    #[allow(non_upper_case_globals)]
    static nextDirectory: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    struct fixtureDirectory(PathBuf);
    impl fixtureDirectory {
        fn create() -> Self {
            let path = Path::new("/tmp").join(format!(
                "unifinet-local-{}-{}-{}",
                std::process::id(),
                nextDirectory.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn endpoint(&self) -> PathBuf {
            // Linux accepts arbitrary filename bytes; APFS rejects invalid UTF-8.
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::ffi::OsStringExt;
                self.0
                    .join(std::ffi::OsString::from_vec(b"endpoint-\xff".to_vec()))
            }
            #[cfg(not(target_os = "linux"))]
            self.0.join("endpoint")
        }
    }
    impl Drop for fixtureDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[cfg(all(
        feature = "hostPolicy",
        feature = "framing",
        any(target_os = "linux", target_os = "macos")
    ))]
    #[test]
    fn nativeUidBoundPolicyFramesRejectReplay() {
        use std::os::unix::fs::MetadataExt;
        use unifinet::{
            control::flows::{
                flowPolicy, flowPolicyState, flowPolicyUpdate, policyRequest, policyRequestSession,
            },
            protocols::{
                framing::newFramedStream,
                local::{acceptLocalUser, bindPrivateLocal, connectLocalUser},
            },
        };
        runtime().block_on(async {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = bindPrivateLocal(&path).unwrap();
            let uid = fs::metadata(&directory.0).unwrap().uid();
            let timeout = Duration::from_secs(2);
            let clientPath = path.clone();
            let client = tokio::spawn(async move {
                let (stream, _) = connectLocalUser(&clientPath, uid, timeout).await.unwrap();
                let mut frames = newFramedStream(stream, 5696).unwrap();
                let challenge: [u8; 32] =
                    frames.readFrame(timeout).await.unwrap().try_into().unwrap();
                let request = policyRequest::new(
                    challenge,
                    1,
                    flowPolicyUpdate::publish {
                        policy: flowPolicy::new(1, &[]).unwrap(),
                    },
                )
                .unwrap()
                .encode()
                .unwrap();
                frames.writeFrame(&request, timeout).await.unwrap();
                assert_eq!(frames.readFrame(timeout).await.unwrap(), b"applied");
                frames.writeFrame(&request, timeout).await.unwrap();
                assert!(frames.readFrame(timeout).await.is_err());
            });
            let server = async {
                let (stream, peer) = acceptLocalUser(&listener, &[uid], timeout).await.unwrap();
                let localPeer::unixCredentials { userId, .. } = peer else {
                    panic!("Wrong native basis");
                };
                let principal = userId.to_be_bytes();
                #[cfg(feature = "policySeal")]
                let (mut gate, challenge) =
                    policyRequestSession::newRandom(&principal, b"isolatedProof").unwrap();
                #[cfg(not(feature = "policySeal"))]
                let (mut gate, challenge) = (
                    policyRequestSession::new([1; 32], &principal, b"isolatedProof").unwrap(),
                    [1; 32], // Fixed fixture-only challenge without the optional entropy feature.
                );
                let mut frames = newFramedStream(stream, 5696).unwrap();
                frames.writeFrame(&challenge, timeout).await.unwrap();
                let request = gate
                    .admit(&frames.readFrame(timeout).await.unwrap())
                    .unwrap();
                let mut state = flowPolicyState::default();
                // Fixture host approval changes memory only; no native admin prompt or enforcement.
                let ticket = gate.approve(&request, &principal, &state, timeout).unwrap();
                gate.applyApproved(request, &ticket, &principal, &mut state)
                    .unwrap();
                frames.writeFrame(b"applied", timeout).await.unwrap();
                assert!(
                    gate.admit(&frames.readFrame(timeout).await.unwrap())
                        .is_err()
                );
                assert_eq!(state.revision(), 1);
                drop(frames);
            };
            server.await;
            client.await.unwrap();
        });
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn privateListenerRefusesOccupiedOrNonprivateDirectories() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use unifinet::protocols::local::bindPrivateLocal;
        runtime().block_on(async {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = bindPrivateLocal(&path).unwrap();
            let mut stream = connectLocal(&path, Duration::from_secs(1)).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            stream.write_all(b"x").await.unwrap();
            let mut bytes = [0; 1];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"x");
            assert!(bindPrivateLocal(&path).is_err());
            drop(listener);
            assert!(
                path.exists(),
                "Drop does not unlink a potentially shared pathname"
            );
            assert!(bindPrivateLocal(&path).is_err());
            fs::remove_file(&path).unwrap();
            fs::write(&path, b"foreign entry").unwrap();
            assert!(bindPrivateLocal(&path).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"foreign entry");
            fs::remove_file(&path).unwrap();
            fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(bindPrivateLocal(&path).is_err());
            assert!(!path.exists());
            fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
            let link = directory.0.join("link");
            symlink(&directory.0, &link).unwrap();
            assert!(bindPrivateLocal(&link.join("socket")).is_err());
            assert!(!directory.0.join("socket").exists());
        });
    }
    #[test]
    fn verifiedServerUidRejectsBeforeReturningTransport() {
        use std::os::unix::fs::MetadataExt;
        use unifinet::protocols::local::connectLocalUser;
        runtime().block_on(async {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = UnixListener::bind(&path).unwrap();
            let uid = fs::metadata(&directory.0).unwrap().uid();
            for (userId, timeout) in [
                (u32::MAX, Duration::from_secs(1)),
                (uid, Duration::ZERO),
                (uid, Duration::MAX),
            ] {
                assert_eq!(
                    connectLocalUser(&path, userId, timeout)
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidInput
                );
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err()
            );
            let otherUid = if uid == 0 { 1 } else { 0 };
            assert_eq!(
                connectLocalUser(&path, otherUid, Duration::from_secs(1))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            let (mut rejected, _) = listener.accept().await.unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), rejected.read(&mut [0]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            let (mut client, peer) = connectLocalUser(&path, uid, Duration::from_secs(1))
                .await
                .unwrap();
            assert!(matches!(peer, localPeer::unixCredentials { userId, .. } if userId == uid));
            let (mut server, _) = listener.accept().await.unwrap();
            client.write_all(&[42]).await.unwrap();
            let mut byte = [0];
            tokio::time::timeout(Duration::from_secs(1), server.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(byte, [42]);
        });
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
            assert_eq!(inspectLocalPeer(&peer).unwrap(), beforeExit);
            peer.write_all(&[7]).await.unwrap();
            assert!(child.0.wait().unwrap().success());
            #[cfg(not(target_os = "macos"))]
            assert_eq!(inspectLocalPeer(&peer).unwrap(), beforeExit);
            #[cfg(target_os = "macos")]
            assert_eq!(
                inspectLocalPeer(&peer).unwrap_err().raw_os_error(),
                Some(libc::ENOTCONN)
            );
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
    fn nativePipeOwnerIsCheckedBeforeReturningConnection() {
        use unifinet::protocols::local::{connectWindowsLocalOwner, inspectWindowsLocalOwner};
        runtime().block_on(async {
            let probePath = name();
            let probeServer = ServerOptions::new().first_pipe_instance(true)
                .reject_remote_clients(true).create(&probePath).unwrap();
            let probe = connectLocal(&probePath, Duration::from_secs(1)).await.unwrap();
            probeServer.connect().await.unwrap();
            let owner = inspectWindowsLocalOwner(&probe).unwrap();
            assert!(owner.starts_with("S-1-"));
            assert_ne!(owner, "S-1-0-0");
            for mismatch in [false, true] {
                let path = name();
                let mut server = ServerOptions::new().first_pipe_instance(true)
                    .reject_remote_clients(true).create(&path).unwrap();
                let expected = if mismatch { "S-1-0-0" } else { &owner };
                let result = connectWindowsLocalOwner(&path, expected, Duration::from_secs(1)).await;
                if mismatch {
                    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
                } else {
                    let mut client = result.unwrap();
                    server.connect().await.unwrap();
                    client.write_all(b"x").await.unwrap();
                    let mut byte = [0];
                    server.read_exact(&mut byte).await.unwrap();
                    assert_eq!(&byte, b"x");
                }
            }
            assert!(matches!(connectWindowsLocalOwner(&probePath, "bad", Duration::from_secs(1)).await,
                Err(error) if error.kind() == io::ErrorKind::InvalidInput));
        });
    }
    #[test]
    fn nativePipeTokenRestoresThreadAndRefusesExistingIdentity() {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use unifinet::protocols::local::inspectWindowsLocalClientToken;
        use windows_sys::Win32::Security::{TOKEN_USER, TokenUser};
        use windows_sys::Win32::{
            Foundation::ERROR_NO_TOKEN,
            Security::{
                EqualSid, GetTokenInformation, ImpersonateSelf, RevertToSelf,
                SecurityImpersonation, TOKEN_QUERY, TokenImpersonation, TokenType,
            },
            System::Threading::{
                GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
            },
        };
        runtime().block_on(async {
            let path = name();
            let mut server = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&path)
                .unwrap();
            let mut client = connectLocal(&path, Duration::from_secs(1)).await.unwrap();
            server.connect().await.unwrap();
            client.write_all(b"x").await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), server.read_exact(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap();
            let token = inspectWindowsLocalClientToken(&server).unwrap();
            let mut current = std::ptr::null_mut();
            assert_eq!(
                unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut current) },
                0
            );
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(ERROR_NO_TOKEN as i32)
            );
            let mut kind = 0i32;
            let mut size = 0;
            assert_ne!(
                unsafe {
                    GetTokenInformation(
                        token.as_raw_handle(),
                        TokenType,
                        (&mut kind as *mut i32).cast(),
                        4,
                        &mut size,
                    )
                },
                0
            );
            assert_eq!(kind, TokenImpersonation);
            assert_eq!(size, 4);
            let mut processToken = std::ptr::null_mut();
            assert_ne!(
                unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut processToken) },
                0
            );
            let processToken = unsafe { OwnedHandle::from_raw_handle(processToken) };
            // Aligned bounded storage holds TOKEN_USER and its maximum-size native SID.
            let mut clientUser = [0usize; 128];
            let mut processUser = [0usize; 128];
            for (handle, buffer) in [
                (token.as_raw_handle(), &mut clientUser),
                (processToken.as_raw_handle(), &mut processUser),
            ] {
                assert_ne!(
                    unsafe {
                        GetTokenInformation(
                            handle,
                            TokenUser,
                            buffer.as_mut_ptr().cast(),
                            std::mem::size_of_val(buffer) as u32,
                            &mut size,
                        )
                    },
                    0
                );
            }
            let clientSid = unsafe { &*clientUser.as_ptr().cast::<TOKEN_USER>() }
                .User
                .Sid;
            let processSid = unsafe { &*processUser.as_ptr().cast::<TOKEN_USER>() }
                .User
                .Sid;
            assert_ne!(unsafe { EqualSid(clientSid, processSid) }, 0);

            assert_ne!(unsafe { ImpersonateSelf(SecurityImpersonation) }, 0);
            let refused = inspectWindowsLocalClientToken(&server);
            let stillImpersonating =
                unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut current) };
            let retained = if stillImpersonating != 0 {
                Some(unsafe { OwnedHandle::from_raw_handle(current) })
            } else {
                None
            };

            // Restore before assertions even when the helper unexpectedly succeeded.
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
            assert!(retained.is_some());
            assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        });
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
