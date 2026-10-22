//! Explicit systemd-resolved runtime server replacement, pinned to its existing owner.
#![allow(non_snake_case)]
use crate::{
    control::{dns::resolvedDnsRequest, finishChange},
    system::timeout::remaining,
};
use std::{io, net::IpAddr, time::Instant};
use zbus::names::BusName;
fn failure(error: zbus::Error) -> io::Error {
    let kind = match &error {
        zbus::Error::MethodError(name, _, _)
            if matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.AccessDenied" | "org.freedesktop.DBus.Error.AuthFailed"
            ) =>
        {
            io::ErrorKind::PermissionDenied
        }
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, "Native resolved request failed")
}
fn servers(request: &resolvedDnsRequest) -> Vec<(i32, Vec<u8>)> {
    request
        .servers
        .iter()
        .map(|value| match value {
            IpAddr::V4(value) => (2, value.octets().to_vec()),
            IpAddr::V6(value) => (10, value.octets().to_vec()),
        })
        .collect()
}
pub(crate) fn setServers(deadline: Instant, request: &resolvedDnsRequest) -> io::Result<()> {
    run(deadline, request, async {
        zbus::connection::Builder::system()
            .map_err(failure)?
            .build()
            .await
            .map_err(failure)
    })
}
#[cfg(test)]
fn setOn(
    connection: &zbus::blocking::Connection,
    deadline: Instant,
    request: &resolvedDnsRequest,
) -> io::Result<()> {
    run(
        deadline,
        request,
        std::future::ready(Ok(connection.inner().clone())),
    )
}
fn run(
    deadline: Instant,
    request: &resolvedDnsRequest,
    connection: impl std::future::Future<Output = io::Result<zbus::Connection>>,
) -> io::Result<()> {
    let mut attempted = false;
    let mut acknowledged = false;
    let result = async_io::block_on(async {
        let work = async {
            crate::control::dns::validate(request)?;
            remaining(deadline)?;
            let connection = connection.await?;
            let bus = zbus::fdo::DBusProxy::new(&connection)
                .await
                .map_err(failure)?;
            let name = BusName::try_from("org.freedesktop.resolve1")
                .map_err(|_| io::Error::other("Invalid native service name"))?;
            let owner = bus
                .get_name_owner(name)
                .await
                .map_err(|_| io::Error::other("Native resolved owner unavailable"))?;
            remaining(deadline)?;
            attempted = true;
            let reply = connection
                .call_method(
                    Some(owner),
                    "/org/freedesktop/resolve1",
                    Some("org.freedesktop.resolve1.Manager"),
                    "SetLinkDNS",
                    &(request.interfaceIndex as i32, servers(request)),
                )
                .await
                .map_err(failure)?;
            acknowledged = true;
            if reply.data().len() > 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Oversized DNS acknowledgement",
                ));
            }
            reply.body().deserialize::<()>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Unexpected DNS acknowledgement")
            })?;
            Ok(())
        };
        let timer = async_io::Timer::at(deadline);
        futures_util::pin_mut!(work, timer);
        match futures_util::future::select(work, timer).await {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS request deadline expired",
            )),
        }
    });
    finishChange(deadline, result, attempted, acknowledged)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn deadlineCoversUnfinishedConnection() {
        let request = resolvedDnsRequest {
            interfaceIndex: 7,
            servers: vec!["192.0.2.53".parse().unwrap()],
        };
        let error = run(
            Instant::now() + std::time::Duration::from_millis(10),
            &request,
            std::future::pending(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            !error
                .get_ref()
                .unwrap()
                .downcast_ref::<crate::control::networkChangeError>()
                .unwrap()
                .submissionAttempted
        );
    }
    #[test]
    fn nativeFailureDoesNotExposeProviderText() {
        let error = failure(zbus::Error::Failure("private resolver detail".into()));
        assert!(!format!("{error:?}").contains("private resolver detail"));
    }
    #[test]
    fn nativeServerFamiliesAndBytes() {
        let request = resolvedDnsRequest {
            interfaceIndex: 7,
            servers: vec![
                "192.0.2.53".parse().unwrap(),
                "2001:db8::53".parse().unwrap(),
            ],
        };
        let rows = servers(&request);
        assert_eq!(rows[0], (2, vec![192, 0, 2, 53]));
        assert_eq!(rows[1].0, 10);
        assert_eq!(rows[1].1.len(), 16);
    }
}
#[cfg(test)]
#[path = "../../../tests/support/dns-control.rs"]
mod privateChecks;
