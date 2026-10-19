#![cfg(feature = "processInfo")]
#![allow(non_snake_case)]
use std::io;
use unifinet::system::processes::openProcess;
#[test]
fn zeroPidIsInvalid() {
    assert_eq!(
        openProcess(0).err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
}
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
mod native {
    use super::*;
    use std::{
        process::{Child, Command, Stdio},
        time::Duration,
    };
    #[allow(non_camel_case_types)]
    struct childGuard(Child);
    impl Drop for childGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[test]
    fn currentProcessHasStableStartMarker() {
        let process = openProcess(std::process::id()).unwrap();
        assert!(process.isRunning().unwrap());
        assert_eq!(process.identity().processId, std::process::id());
        let repeated = openProcess(std::process::id()).unwrap();
        assert_eq!(process.identity(), repeated.identity());
        assert!(process.identity().start.unitsPerSecond > 0);
        #[cfg(target_os = "linux")]
        assert_eq!(process.identity().start.basis, "linuxProcStartTicks");
        #[cfg(target_os = "windows")]
        assert_eq!(process.identity().start.basis, "windowsFiletime100ns");
        #[cfg(target_os = "macos")]
        assert_eq!(process.identity().start.basis, "macosBsdStartMicroseconds");
    }
    #[test]
    fn retainedHandleTracksExitedChild() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "native::childFixture", "--ignored"])
            .env("unifinetProcessFixture", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = childGuard(child);
        let process = openProcess(child.0.id()).unwrap();
        let identity = process.identity().clone();
        assert!(process.isRunning().unwrap());
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(!process.isRunning().unwrap());
        assert!(!process.isRunning().unwrap());
        assert_eq!(process.identity(), &identity);
    }
    #[test]
    #[ignore = "Internal child fixture selected only by the lifecycle test"]
    fn childFixture() {
        if std::env::var("unifinetProcessFixture").as_deref() == Ok("1") {
            std::thread::sleep(Duration::from_secs(30));
        }
    }
}
