#![cfg(feature = "packetPacing")]
#![allow(non_snake_case)]
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use unifinet::control::packetPacing::{packetPacing, packetPacingRelease};

#[test]
fn serializesWithoutEarlyReleaseOrCatchUpBurst() {
    let now = Instant::now();
    let mut queue = packetPacing::new(100, 4, 400, Duration::from_secs(10)).unwrap();
    assert_eq!(
        queue.enqueue(1, 100, now).unwrap(),
        now + Duration::from_secs(1)
    );
    assert_eq!(
        queue.enqueue(2, 100, now).unwrap(),
        now + Duration::from_secs(2)
    );
    assert!(queue.popReady(now + Duration::from_millis(999)).is_none());
    assert!(matches!(
        queue.popReady(now + Duration::from_secs(3)),
        Some(packetPacingRelease::ready(1))
    ));
    assert_eq!(queue.nextDeadline(), Some(now + Duration::from_secs(4)));
    assert!(queue.popReady(now + Duration::from_secs(3)).is_none());
    assert!(matches!(
        queue.popReady(now + Duration::from_secs(4)),
        Some(packetPacingRelease::ready(2))
    ));
    assert_eq!(queue.pendingBytes(), 0);
    assert_eq!(queue.pendingPackets(), 0);
    assert_eq!(queue.nextDeadline(), None);
    assert_eq!(
        queue.enqueue(3, 100, now + Duration::from_secs(4)).unwrap(),
        now + Duration::from_secs(5)
    );
}

#[test]
fn rejectsBoundsWithoutLosingOwnershipOrChangingQueue() {
    let now = Instant::now();
    let mut queue = packetPacing::new(100, 1, 100, Duration::from_secs(2)).unwrap();
    let error = queue.enqueue("private", 0, now).unwrap_err();
    assert_eq!(error.item, "private");
    assert_eq!(error.kind, io::ErrorKind::InvalidInput);
    assert!(!format!("{error:?}").contains("private"));
    queue.enqueue("first", 100, now).unwrap();
    assert_eq!(queue.enqueue("second", 1, now).unwrap_err().item, "second");
    assert_eq!(queue.pendingBytes(), 100);
    assert_eq!(queue.pendingPackets(), 1);
    assert!(queue.canEnqueue(1, now).is_err());
    assert!(matches!(
        queue.popReady(now + Duration::from_secs(1)),
        Some(packetPacingRelease::ready("first"))
    ));
    assert!(queue.enqueue("old clock", 1, now).is_err());
    assert_eq!(queue.pendingPackets(), 0);
}

#[test]
fn roundsUpServiceTimeAndExpiresRatherThanSendingLate() {
    let now = Instant::now();
    let mut queue = packetPacing::new(3, 3, 30, Duration::from_secs(2)).unwrap();
    assert_eq!(
        queue.enqueue(1, 1, now).unwrap(),
        now + Duration::from_nanos(333_333_334)
    );
    queue.enqueue(2, 1, now).unwrap();
    assert!(matches!(
        queue.popReady(now + Duration::from_secs(2)),
        Some(packetPacingRelease::ready(1))
    ));
    // The second packet's residence limit wins over release spacing after a stalled timer.
    assert_eq!(
        queue.nextDeadline(),
        Some(now + Duration::from_secs(2) + Duration::from_nanos(1))
    );
    assert!(matches!(
        queue.popReady(now + Duration::from_secs(2) + Duration::from_nanos(1)),
        Some(packetPacingRelease::expired(2))
    ));
    assert_eq!(queue.pendingBytes(), 0);
}

#[test]
fn admissionUsesRebasedTailAndBothMemoryCaps() {
    let now = Instant::now();
    let mut queue = packetPacing::new(100, 10, 250, Duration::from_secs(3)).unwrap();
    queue.enqueue(1, 100, now).unwrap();
    queue.enqueue(2, 100, now).unwrap();
    assert!(queue.enqueue(3, 51, now).is_err());
    assert!(matches!(
        queue.popReady(now + Duration::from_millis(2500)),
        Some(packetPacingRelease::ready(1))
    ));
    assert_eq!(
        queue
            .canEnqueue(100, now + Duration::from_millis(2500))
            .unwrap(),
        now + Duration::from_millis(4500)
    );
    assert!(
        queue
            .enqueue(4, u64::MAX, now + Duration::from_millis(2500))
            .is_err()
    );
    let mut slow = packetPacing::new(1, 2, 10, Duration::from_secs(1)).unwrap();
    assert!(slow.enqueue(1, 2, now).is_err());
    assert_eq!(
        slow.enqueue(2, 1, now).unwrap(),
        now + Duration::from_secs(1)
    );
}

#[test]
fn validatesConfigurationAndStopDropsItemsPermanently() {
    for (rate, packets, bytes, delay) in [
        (0, 1, 1, Duration::from_secs(1)),
        (1_099_511_627_777, 1, 1, Duration::from_secs(1)),
        (1, 0, 1, Duration::from_secs(1)),
        (1, 4097, 1, Duration::from_secs(1)),
        (1, 1, 0, Duration::from_secs(1)),
        (1, 1, 67_108_865, Duration::from_secs(1)),
        (1, 1, 1, Duration::ZERO),
        (1, 1, 1, Duration::from_secs(61)),
    ] {
        assert!(packetPacing::<()>::new(rate, packets, bytes, delay).is_err());
    }
    #[allow(non_camel_case_types)]
    struct owned(Arc<AtomicUsize>);
    impl Drop for owned {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let count = Arc::new(AtomicUsize::new(0));
    let mut queue = packetPacing::new(10, 2, 10, Duration::from_secs(1)).unwrap();
    queue
        .enqueue(owned(count.clone()), 1, Instant::now())
        .unwrap();
    queue.clear();
    assert_eq!(count.load(Ordering::SeqCst), 1);
    queue
        .enqueue(owned(count.clone()), 1, Instant::now())
        .unwrap();
    queue.stop();
    queue.clear();
    queue.stop();
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(queue.pendingBytes(), 0);
    assert_eq!(queue.nextDeadline(), None);
    let error = queue
        .enqueue(owned(count.clone()), 1, Instant::now())
        .unwrap_err();
    assert_eq!(error.kind, io::ErrorKind::NotConnected);
    drop(error);
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

#[test]
fn regressedTimerAndExpiredQueueNeverSendOrRefresh() {
    let now = Instant::now();
    let mut queue = packetPacing::new(100, 3, 300, Duration::from_secs(3)).unwrap();
    queue.enqueue(1, 100, now).unwrap();
    queue.enqueue(2, 100, now).unwrap();
    assert!(queue.popReady(now + Duration::from_millis(900)).is_none());
    assert!(queue.popReady(now).is_none());
    assert_eq!(queue.pendingPackets(), 2);
    assert_eq!(queue.nextDeadline(), Some(now + Duration::from_secs(1)));
    let late = now + Duration::from_secs(4);
    assert!(matches!(
        queue.popReady(late),
        Some(packetPacingRelease::expired(1))
    ));
    assert!(matches!(
        queue.popReady(late),
        Some(packetPacingRelease::expired(2))
    ));
    assert!(queue.popReady(late).is_none());
    assert_eq!(
        queue.enqueue(3, 100, late).unwrap(),
        late + Duration::from_secs(1)
    );
    assert!(queue.popReady(late).is_none());
    assert!(matches!(
        queue.popReady(late + Duration::from_secs(1)),
        Some(packetPacingRelease::ready(3))
    ));
}
