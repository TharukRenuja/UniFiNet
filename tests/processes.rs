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
        let image = process.image().unwrap();
        assert_eq!(&image.identity, process.identity());
        assert!(!image.path.as_os_str().is_empty());
        assert!(image.path.is_absolute());
        #[cfg(target_os = "linux")]
        assert_eq!(image.provider, "linuxProcfsExeLink");
        #[cfg(target_os = "windows")]
        assert_eq!(image.provider, "windowsWin32ProcessImage");
        #[cfg(target_os = "macos")]
        assert_eq!(image.provider, "macosProcPidPath");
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
        assert!(!process.image().unwrap().path.as_os_str().is_empty());
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(!process.isRunning().unwrap());
        assert!(!process.isRunning().unwrap());
        assert_eq!(process.identity(), &identity);
        assert_eq!(process.image().unwrap_err().kind(), io::ErrorKind::NotFound);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn imageChangesAcrossExecAndRetainsDeletedLinkText() {
        use std::{
            fs,
            io::{BufRead, Write},
            os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
            time::{Instant, SystemTime, UNIX_EPOCH},
        };
        #[allow(non_camel_case_types)]
        struct imageDirectory(std::path::PathBuf);
        impl Drop for imageDirectory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let folder = std::env::temp_dir().join(format!(
            "unifinet-image-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&folder).unwrap();
        let folder = imageDirectory(folder);
        let imagePath = folder.0.join("image");
        fs::copy(std::env::current_exe().unwrap(), &imagePath).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native::childFixture",
                "--ignored",
                "--nocapture",
            ])
            .env("unifinetProcessFixture", "exec")
            .env("unifinetProcessImage", &imagePath)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = childGuard(child);
        let (ready, wait) = std::sync::mpsc::channel();
        let output = child.0.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(output).lines() {
                if line.unwrap().contains("unifinetImageReady") {
                    let _ = ready.send(());
                }
            }
        });
        wait.recv_timeout(Duration::from_secs(3)).unwrap();
        let process = openProcess(child.0.id()).unwrap();
        let identity = process.identity().clone();
        let beforeImage = process.pinImage().unwrap();
        assert_eq!(beforeImage.identity(), &identity);
        assert!(
            beforeImage
                .refersToSameFile(&process.pinImage().unwrap())
                .unwrap()
        );
        assert_ne!(process.image().unwrap().path, imagePath);
        child
            .0
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"exec\n")
            .unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if process.image().is_ok_and(|image| image.path == imagePath) {
                break;
            }
            assert!(Instant::now() < until, "Native image did not reflect exec");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(openProcess(child.0.id()).unwrap().identity(), &identity);
        let afterImage = process.pinImage().unwrap();
        assert!(!beforeImage.refersToSameFile(&afterImage).unwrap());
        fs::remove_file(&imagePath).unwrap();
        fs::copy(std::env::current_exe().unwrap(), &imagePath).unwrap();
        assert!(
            afterImage
                .refersToSameFile(&process.pinImage().unwrap())
                .unwrap()
        );
        assert!(
            process
                .image()
                .unwrap()
                .path
                .as_os_str()
                .as_bytes()
                .ends_with(b" (deleted)")
        );
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        reader.join().unwrap();
        assert!(afterImage.refersToSameFile(&afterImage).unwrap());
        assert_eq!(
            process.pinImage().err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(process.image().unwrap_err().kind(), io::ErrorKind::NotFound);
    }
    #[test]
    #[ignore = "Internal child fixture selected only by the lifecycle test"]
    fn childFixture() {
        #[cfg(target_os = "linux")]
        if std::env::var("unifinetProcessFixture").as_deref() == Ok("exec") {
            use std::{io::Write, os::unix::process::CommandExt};
            println!("unifinetImageReady");
            std::io::stdout().flush().unwrap();
            std::io::stdin().read_line(&mut String::new()).unwrap();
            let error = Command::new(std::env::var_os("unifinetProcessImage").unwrap())
                .args(["--exact", "native::childFixture", "--ignored"])
                .env("unifinetProcessFixture", "1")
                .exec();
            panic!("Controlled exec fixture failed: {error}");
        }
        if std::env::var("unifinetProcessFixture").as_deref() == Ok("1") {
            std::thread::sleep(Duration::from_secs(30));
        }
    }
}

#[test]
fn processInventoryBounds() {
    use std::time::Duration;
    use unifinet::system::processes::listProcesses;
    for (timeout, count) in [
        (Duration::ZERO, 1),
        (Duration::from_secs(1), 0),
        (Duration::from_secs(1), 16385),
    ] {
        assert_eq!(
            listProcesses(timeout, count).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
#[test]
fn nativeProcessInventoryIncludesCaller() {
    use std::time::Duration;
    use unifinet::system::processes::listProcesses;
    let result = listProcesses(Duration::from_secs(3), 16384).unwrap();
    assert!(result.processIds.contains(&std::process::id()));
    assert!(!result.processIds.contains(&0));
    assert!(result.processIds.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(
        !result.truncated,
        "Fixture requires fewer than16384 visible processes"
    );
    let bounded = listProcesses(Duration::from_secs(3), 1).unwrap();
    assert!(bounded.processIds.len() <= 1);
    assert!(bounded.truncated);
}
