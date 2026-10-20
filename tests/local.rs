#![cfg(feature = "localIpc")]
#![allow(non_snake_case, non_camel_case_types)]
use std::{io, path::Path, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unifinet::protocols::local::connectLocal;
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
    fn nativePathAndByteExchange() {
        runtime().block_on(async {
            let directory = fixtureDirectory::create();
            let path = directory.endpoint();
            let listener = UnixListener::bind(&path).unwrap();
            let mut client = connectLocal(&path, Duration::from_secs(1)).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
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
