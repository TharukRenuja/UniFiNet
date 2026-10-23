//! Read-only macOS connection windows with a live main run loop; no network changes.
#![allow(non_snake_case)]
#[cfg(target_os = "macos")]
fn main() -> std::io::Result<()> {
    use std::{
        ffi::c_void,
        io,
        time::{Duration, Instant},
    };
    use unifinet::control::wifi::{
        connectionObservation, connectionObservationTarget, observeConnection,
    };
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopDefaultMode: *const c_void;
        fn CFRunLoopRunInMode(
            mode: *const c_void,
            seconds: f64,
            returnAfterSourceHandled: u8,
        ) -> i32;
    }
    let name = std::env::args().nth(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Supply an explicit Wi-Fi interface name",
        )
    })?;
    for _ in 0..3 {
        let target = connectionObservationTarget::macosInterface(name.clone());
        let worker =
            std::thread::spawn(move || observeConnection(Duration::from_millis(500), &target));
        let deadline = Instant::now() + Duration::from_secs(15);
        while !worker.is_finished() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Native observation worker exceeded proof deadline",
                ));
            }
            // Process framework/main-queue callbacks without blocking this thread on the worker.
            unsafe {
                CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, 1);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let observation = worker
            .join()
            .map_err(|_| io::Error::other("Observation worker panicked"))??;
        let connectionObservation::macos(observation) = observation else {
            return Err(io::Error::other("Unexpected observation provider"));
        };
        assert!(observation.baseline.is_some());
        assert!(observation.baselineOrderingUncertain);
        assert!(observation.events.len() <= 128);
        println!(
            "CoreWLAN window completed; events={}",
            observation.events.len()
        );
    }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("This native proof requires macOS");
    std::process::exit(2);
}
