#![cfg(all(windows, feature = "localIpc"))]
#![allow(non_snake_case)]
use std::{path::Path, time::Duration};
use unifinet::protocols::local::{connectLocal, createWindowsLocalServer};
#[test]
#[ignore = "Run tests/native/admission.ps1 under an ordinary Windows account"]
fn nativeSidPolicyAndExclusiveLifetime() {
    let sid =
        std::env::var("UNIFINET_TEST_SID").expect("Native gate supplies the current Windows SID");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let name = format!(
                r"\\.\pipe\unifinetAdmission{}{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let path = Path::new(&name);
            assert!(createWindowsLocalServer(path, "S-1-5-99999999999999999999999999").is_err());
            let server = createWindowsLocalServer(path, &sid).unwrap();
            assert_eq!(
                createWindowsLocalServer(path, &sid)
                    .unwrap_err()
                    .raw_os_error(),
                Some(5)
            );
            let mut client = connectLocal(path, Duration::from_secs(2)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), server.connect())
                .await
                .unwrap()
                .unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut byte = [0];
            client.write_all(&[7]).await.unwrap();
            let mut server = server;
            tokio::time::timeout(Duration::from_secs(2), server.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(byte, [7]);
            drop(client);
            drop(server);
            // NULL SID is a valid trustee but does not match the ordinary client's token.
            let denied = createWindowsLocalServer(path, "S-1-0-0").unwrap();
            assert_eq!(
                connectLocal(path, Duration::from_secs(2))
                    .await
                    .unwrap_err()
                    .raw_os_error(),
                Some(5)
            );
            drop(denied);
            drop(createWindowsLocalServer(path, &sid).unwrap());
        });
}
