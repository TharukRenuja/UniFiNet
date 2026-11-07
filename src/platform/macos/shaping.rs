//! Fixed-argv adapter to the installed command, without private dummynet structure guesses.
#![allow(non_snake_case, non_camel_case_types)]
use crate::control::queues::{macosPipeRequest, macosShapingError};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub(crate) fn configure(deadline: Instant, request: macosPipeRequest) -> io::Result<()> {
    run(deadline, &configuration(request))
}
pub(crate) fn remove(deadline: Instant, pipeId: u16) -> io::Result<()> {
    run(
        deadline,
        &["pipe".to_owned(), pipeId.to_string(), "delete".to_owned()],
    )
}
fn configuration(request: macosPipeRequest) -> Vec<String> {
    vec![
        "pipe".to_owned(),
        request.pipeId.to_string(),
        "config".to_owned(),
        "bw".to_owned(),
        request.rateBitsPerSecond.to_string(),
        "delay".to_owned(),
        request.delayMillis.to_string(),
    ]
}
struct pendingCommand(Option<Child>);
impl Drop for pendingCommand {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
fn failure(
    kind: io::ErrorKind,
    nativeOsError: Option<i32>,
    exitCode: Option<i32>,
    childReaped: bool,
) -> io::Error {
    io::Error::new(
        kind,
        macosShapingError {
            changeMayBeApplied: true,
            nativeOsError,
            exitCode,
            childReaped,
        },
    )
}
fn supervise(mut child: pendingCommand, deadline: Instant) -> io::Result<()> {
    loop {
        match child.0.as_mut().unwrap().try_wait() {
            Ok(Some(status)) => {
                child.0.take();
                if !status.success() {
                    return Err(failure(io::ErrorKind::Other, None, status.code(), true));
                }
                if Instant::now() >= deadline {
                    return Err(failure(io::ErrorKind::TimedOut, None, status.code(), true));
                }
                return Ok(());
            }
            Ok(None) => (),
            Err(error) => {
                let command = child.0.as_mut().unwrap();
                let _ = command.kill();
                let reaped = command.wait().is_ok();
                if reaped {
                    child.0.take();
                }
                return Err(failure(error.kind(), error.raw_os_error(), None, reaped));
            }
        }
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
        else {
            let command = child.0.as_mut().unwrap();
            let kill = command.kill();
            let result = command.wait();
            let reaped = result.is_ok();
            let exitCode = result.as_ref().ok().and_then(|status| status.code());
            let nativeOsError = kill
                .err()
                .and_then(|error| error.raw_os_error())
                .or_else(|| result.err().and_then(|error| error.raw_os_error()));
            if reaped {
                child.0.take();
            }
            return Err(failure(
                io::ErrorKind::TimedOut,
                nativeOsError,
                exitCode,
                reaped,
            ));
        };
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}
fn run(deadline: Instant, arguments: &[String]) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Dedicated pipe deadline expired before dispatch",
        ));
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Dedicated pipe control requires an already privileged caller",
        ));
    }
    let metadata = fs::metadata("/sbin/dnctl")?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o6022 != 0
        || metadata.mode() & 0o111 == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Untrusted dedicated pipe executable",
        ));
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Dedicated pipe deadline expired before spawn",
        ));
    }
    let child = Command::new("/sbin/dnctl")
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    supervise(pendingCommand(Some(child)), deadline)
}
#[cfg(test)]
mod checks {
    use super::*;
    #[test]
    fn fixedArgumentsCannotSelectOtherPipesOrGlobalActions() {
        assert_eq!(
            remove(Instant::now(), 1).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            configure(
                Instant::now(),
                macosPipeRequest {
                    pipeId: 1,
                    rateBitsPerSecond: 1,
                    delayMillis: 0
                }
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut
        );
        let arguments = configuration(macosPipeRequest {
            pipeId: 65535,
            rateBitsPerSecond: i32::MAX as u32,
            delayMillis: 60000,
        });
        assert_eq!(
            arguments,
            [
                "pipe",
                "65535",
                "config",
                "bw",
                "2147483647",
                "delay",
                "60000"
            ]
        );
        assert!(
            !arguments
                .iter()
                .any(|value| ["flush", "enable", "disable", "pfctl"].contains(&value.as_str()))
        );
    }
    #[test]
    fn childFailuresAndDeadlineExposePossibleMutationAndReap() {
        let spawn = |path: &str, arguments: &[&str]| {
            pendingCommand(Some(
                Command::new(path)
                    .args(arguments)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            ))
        };
        supervise(
            spawn("/usr/bin/true", &[]),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let error = supervise(
            spawn("/usr/bin/false", &[]),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err();
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<macosShapingError>()
            .unwrap();
        assert!(detail.changeMayBeApplied && detail.childReaped);
        assert_eq!(detail.exitCode, Some(1));
        let error = supervise(
            spawn("/bin/sleep", &["10"]),
            Instant::now() + Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<macosShapingError>()
            .unwrap();
        assert!(detail.changeMayBeApplied && detail.childReaped);
    }
}
