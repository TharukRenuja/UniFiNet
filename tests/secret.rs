#![cfg(feature = "policySecret")]
#![allow(non_snake_case)]
#[test]
fn invalidInputsNeverOpenSessionBus() {
    use std::{io::ErrorKind, time::Duration};
    use unifinet::control::secret::{openSecretCollection, secretTransport};
    async_io::block_on(async {
        for path in [
            "/",
            "",
            "/org/freedesktop/secrets/aliases/default",
            "/org/freedesktop/secrets/collection/../x",
        ] {
            assert_eq!(
                openSecretCollection(path, secretTransport::plain, Duration::from_secs(1))
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                ErrorKind::InvalidInput
            );
        }
        for timeout in [Duration::ZERO, Duration::MAX] {
            assert_eq!(
                openSecretCollection(
                    "/org/freedesktop/secrets/collection/profile",
                    secretTransport::plain,
                    timeout
                )
                .await
                .err()
                .unwrap()
                .kind(),
                ErrorKind::InvalidInput
            );
        }
    });
}
