//! Bounded process-local pacing of owned packets; callers supply the monotonic clock and timer.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    collections::VecDeque,
    fmt, io,
    time::{Duration, Instant},
};

/// Rejected ownership is returned to the caller and never logged by Debug.
pub struct packetPacingError<T> {
    pub item: T,
    pub kind: io::ErrorKind,
}
impl<T> fmt::Debug for packetPacingError<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("packetPacingError")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Expired items must be dropped, never passed to a native send/allow operation.
pub enum packetPacingRelease<T> {
    ready(T),
    expired(T),
}
struct queuedPacket<T> {
    item: T,
    byteCount: u64,
    service: Duration,
    expires: Instant,
}

/// Single-owner scheduler; a native host may protect it with its existing callback mutex.
/// Enqueue reserves time, not delivery. Rates count caller-supplied bytes, with no initial burst.
/// Neither packet authority nor quota persistence is supplied. Stop is permanent for this instance.
pub struct packetPacing<T> {
    queue: VecDeque<queuedPacket<T>>,
    rateBytesPerSecond: u64,
    maxPackets: usize,
    maxBytes: u64,
    maxDelay: Duration,
    pendingBytes: u64,
    pendingService: Duration,
    headDue: Option<Instant>,
    lastSeen: Option<Instant>,
    stopped: bool,
}
impl<T> packetPacing<T> {
    /// Caps: 1 TiB/s, 4096 packets, 64 MiB retained bytes, 60 seconds residence.
    /// All values must be positive; allocation occurs here, never while enqueueing.
    pub fn new(
        rateBytesPerSecond: u64,
        maxPackets: usize,
        maxBytes: u64,
        maxDelay: Duration,
    ) -> io::Result<Self> {
        if rateBytesPerSecond == 0
            || rateBytesPerSecond > 1 << 40
            || maxPackets == 0
            || maxPackets > 4096
            || maxBytes == 0
            || maxBytes > 64 * 1024 * 1024
            || maxDelay.is_zero()
            || maxDelay > Duration::from_secs(60)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Pacing limits are outside supported bounds",
            ));
        }
        let mut queue = VecDeque::new();
        queue
            .try_reserve_exact(maxPackets)
            .map_err(|_| io::Error::other("Cannot allocate bounded packet queue"))?;
        Ok(Self {
            queue,
            rateBytesPerSecond,
            maxPackets,
            maxBytes,
            maxDelay,
            pendingBytes: 0,
            pendingService: Duration::ZERO,
            headDue: None,
            lastSeen: None,
            stopped: false,
        })
    }
    fn admission(&self, byteCount: u64, now: Instant) -> io::Result<(Instant, Instant, Duration)> {
        if self.stopped {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Packet pacing has stopped",
            ));
        }
        if self.lastSeen.is_some_and(|previous| now < previous)
            || byteCount == 0
            || byteCount > self.maxBytes
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid packet size or regressed pacing clock",
            ));
        }
        if self.queue.len() == self.maxPackets || byteCount > self.maxBytes - self.pendingBytes {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Packet pacing queue is full",
            ));
        }
        let nanos =
            (u128::from(byteCount) * 1_000_000_000).div_ceil(u128::from(self.rateBytesPerSecond));
        let service = Duration::from_nanos(nanos as u64);
        let tail = if let Some(front) = self.queue.front() {
            self.headDue
                .unwrap()
                .max(now)
                .checked_add(self.pendingService - front.service)
        } else {
            Some(now)
        };
        let due = tail.and_then(|tail| tail.checked_add(service));
        let expires = now.checked_add(self.maxDelay);
        let (Some(due), Some(expires)) = (due, expires) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Pacing deadline overflow",
            ));
        };
        // Expiration's wake-up must remain representable even when due equals expires.
        if due > expires || expires.checked_add(Duration::from_nanos(1)).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Packet exceeds maximum queue residence",
            ));
        }
        Ok((due, expires, service))
    }
    /// A non-mutating admission check. Keep the same exclusive lock through native retention
    /// and enqueue; another admission or release can otherwise invalidate this result.
    pub fn canEnqueue(&self, byteCount: u64, now: Instant) -> io::Result<Instant> {
        self.admission(byteCount, now).map(|(due, _, _)| due)
    }
    pub fn enqueue(
        &mut self,
        item: T,
        byteCount: u64,
        now: Instant,
    ) -> Result<Instant, packetPacingError<T>> {
        let (due, expires, service) = match self.admission(byteCount, now) {
            Ok(plan) => plan,
            Err(error) => {
                return Err(packetPacingError {
                    item,
                    kind: error.kind(),
                });
            }
        };
        if self.queue.is_empty() {
            self.headDue = Some(due);
        }
        self.pendingBytes += byteCount;
        self.pendingService += service;
        self.lastSeen = Some(now);
        self.queue.push_back(queuedPacket {
            item,
            byteCount,
            service,
            expires,
        });
        Ok(due)
    }
    /// Next send eligibility or expiration wake-up, whichever comes first.
    pub fn nextDeadline(&self) -> Option<Instant> {
        let front = self.queue.front()?;
        Some(
            self.headDue
                .unwrap()
                .min(front.expires.checked_add(Duration::from_nanos(1)).unwrap()),
        )
    }
    /// Removes at most one item, allocating nothing. A late timer never releases a catch-up burst:
    /// the next packet must wait its full service interval after this actual removal.
    /// A regressed clock returns None without changing state. Residence includes time before pop.
    pub fn popReady(&mut self, now: Instant) -> Option<packetPacingRelease<T>> {
        if self.lastSeen.is_some_and(|previous| now < previous) {
            return None;
        }
        self.lastSeen = Some(now);
        let front = self.queue.front()?;
        let expired = now > front.expires;
        if !expired && now < self.headDue.unwrap() {
            return None;
        }
        let packet = self.queue.pop_front().unwrap();
        self.pendingBytes -= packet.byteCount;
        self.pendingService -= packet.service;
        self.headDue = self.queue.front().map(|front| {
            // Enqueue's finite residence bound guarantees this addition for admitted clocks;
            // if a caller supplies an extreme future clock, expiration still removes the item.
            now.checked_add(front.service).unwrap_or(front.expires)
        });
        Some(if expired {
            packetPacingRelease::expired(packet.item)
        } else {
            packetPacingRelease::ready(packet.item)
        })
    }
    pub fn pendingPackets(&self) -> usize {
        self.queue.len()
    }
    pub fn pendingBytes(&self) -> u64 {
        self.pendingBytes
    }
    /// Drops retained items and permanently closes this scheduler; it cannot grant a fresh burst.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.clear();
    }
    /// Drops queued ownership while preserving limits, the observed clock and stopped status.
    /// Hosts use this only when separately retiring the old packet policy generation.
    pub fn clear(&mut self) {
        self.queue.clear();
        self.pendingBytes = 0;
        self.pendingService = Duration::ZERO;
        self.headDue = None;
    }
}
