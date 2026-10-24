//! Bounded observation accounting extracted from Aura. No native collection or enforcement.
//! Native adapters supply counter identities, process-lifetime evidence and measurement bases.
// Public identifiers follow the project's camelCase convention.
#![allow(non_snake_case, non_camel_case_types)]

use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
};

#[allow(non_upper_case_globals)]
const maxCounters: usize = 16384;
#[allow(non_upper_case_globals)]
const maxObservations: usize = 4096;

pub fn validateUtcTimestamp(date: &str) -> Result<(), String> {
    // Collector emits a fixed UTC timestamp; do not accept arbitrary display text.
    if date.len() != 30
        || !date.bytes().enumerate().all(|(index, value)| match index {
            4 | 7 => value == b'-',
            10 => value == b'T',
            13 | 16 => value == b':',
            19 => value == b'.',
            29 => value == b'Z',
            _ => value.is_ascii_digit(),
        })
    {
        return Err("Invalid collector UTC timestamp".into());
    }
    let year: u32 = date[0..4].parse().unwrap();
    let month: u32 = date[5..7].parse().unwrap();
    let day: u32 = date[8..10].parse().unwrap();
    let hour: u32 = date[11..13].parse().unwrap();
    let minute: u32 = date[14..16].parse().unwrap();
    let second: u32 = date[17..19].parse().unwrap();
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    if year == 0 || day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return Err("Invalid collector UTC calendar value".into());
    }
    Ok(())
}

#[derive(Clone, PartialEq)]
pub struct counterSample {
    pub sampleIndex: u64,
    pub socketCookie: u64,
    pub ownerPid: u32,
    pub processStartedNs: u64,
    pub identityState: String,
    pub sentBytes: u64,
    pub receivedBytes: u64,
    pub monotonicNs: Option<u64>,
    pub observedAt: Option<String>,
}

// Diagnostic formatting must not implicitly log process, timing or usage evidence.
impl fmt::Debug for counterSample {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.debug_struct("counterSample").finish_non_exhaustive()
    }
}

impl counterSample {
    pub fn validate(&self) -> Result<(), String> {
        if self.socketCookie == 0 {
            return Err("Socket cookie must be nonzero".into());
        }
        match self.identityState.as_str() {
            "observed" if self.ownerPid > 0 && self.processStartedNs > 0 => {}
            "pidOnly" if self.ownerPid > 0 && self.processStartedNs == 0 => {}
            "unknown" | "shared" if self.ownerPid == 0 && self.processStartedNs == 0 => {}
            _ => return Err("Invalid ownership evidence".into()),
        }
        if self.monotonicNs.is_some() != self.observedAt.is_some() {
            return Err("Both clock fields must be present or unavailable".into());
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct measurementContext {
    pub byteBasis: String,
    pub processTimeBasis: String,
}

pub fn validateSessionId(sessionId: &str) -> Result<(), String> {
    if sessionId.is_empty()
        || sessionId.len() > 128
        || !sessionId
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err("Invalid collector session identifier".into());
    }
    Ok(())
}

#[derive(Clone)]
pub struct observationCore {
    sessionId: String,
    measurement: measurementContext,
    counters: BTreeMap<u64, counterSample>,
    observations: VecDeque<Value>,
    processes: BTreeMap<String, Value>,
    sequence: u64,
    resetCount: u64,
    gapCount: u64,
    evictedCount: u64,
    state: String,
    lastSample: Option<u64>,
    nativeHealth: Option<Value>,
}

impl observationCore {
    pub fn new(sessionId: String, measurement: measurementContext) -> Result<Self, String> {
        validateSessionId(&sessionId)?;
        for basis in [&measurement.byteBasis, &measurement.processTimeBasis] {
            if basis.is_empty()
                || basis.len() > 64
                || !basis
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err("Invalid measurement context".into());
            }
        }
        Ok(Self {
            sessionId,
            measurement,
            counters: BTreeMap::new(),
            observations: VecDeque::new(),
            processes: BTreeMap::new(),
            sequence: 0,
            resetCount: 0,
            gapCount: 0,
            evictedCount: 0,
            state: "starting".into(),
            lastSample: None,
            nativeHealth: None,
        })
    }

    fn processId(&self, sample: &counterSample) -> Option<String> {
        (sample.identityState == "observed").then(|| {
            format!(
                "{}-p{}-{}",
                self.sessionId, sample.ownerPid, sample.processStartedNs
            )
        })
    }

    pub fn ingest(&mut self, sample: counterSample) -> Result<Option<Value>, String> {
        sample.validate()?;
        if self
            .lastSample
            .is_some_and(|index| sample.sampleIndex < index)
        {
            return Err("Out-of-order collector sample".into());
        }
        let previous = self.counters.get(&sample.socketCookie);
        if let Some(previous) = previous {
            if sample.sampleIndex == previous.sampleIndex {
                return if sample == *previous {
                    Ok(None)
                } else {
                    Err("Conflicting duplicate sample".into())
                };
            }
            if let (Some(before), Some(now)) = (previous.monotonicNs, sample.monotonicNs)
                && now <= before
            {
                return Err("Non-increasing monotonic clock".into());
            }
            if previous.monotonicNs.is_some() != sample.monotonicNs.is_some() {
                return Err("Clock basis changed within collector session".into());
            }
            // Observed ownership may become shared, but cannot silently become another lifetime.
            if previous.identityState == "shared" && sample.identityState != "shared" {
                return Err("Shared ownership regressed".into());
            }
            if previous.identityState == "observed"
                && sample.identityState != "shared"
                && (previous.ownerPid != sample.ownerPid
                    || previous.processStartedNs != sample.processStartedNs
                    || sample.identityState != "observed")
            {
                return Err("Observed socket ownership changed without shared evidence".into());
            }
        } else if self.counters.len() >= maxCounters {
            return Err("Counter resource limit reached".into());
        }
        let processInstanceId = self.processId(&sample);
        if let Some(id) = &processInstanceId
            && !self.processes.contains_key(id)
            && self.processes.len() >= maxCounters
        {
            return Err("Process resource limit reached".into());
        }
        let mut observation = None;
        if let Some(previous) = previous {
            if sample.sentBytes < previous.sentBytes
                || sample.receivedBytes < previous.receivedBytes
            {
                self.resetCount += 1; // Reset establishes a baseline; never invent a delta.
            } else {
                let contiguous = sample.sampleIndex == previous.sampleIndex + 1;
                if !contiguous {
                    self.gapCount += 1;
                }
                let sameOwner =
                    processInstanceId.is_some() && processInstanceId == self.processId(previous);
                self.sequence += 1;
                let sentBytes = sample.sentBytes - previous.sentBytes;
                let receivedBytes = sample.receivedBytes - previous.receivedBytes;
                let elapsedNs = sample
                    .monotonicNs
                    .zip(previous.monotonicNs)
                    .map(|(now, before)| now - before);
                observation = Some(json!({
                    "observationId": format!("{}-o{}", self.sessionId, self.sequence),
                    "collectorSessionId": self.sessionId, "sequence": self.sequence.to_string(),
                    "counterInstanceId": format!("{}-s{}", self.sessionId, sample.socketCookie),
                    "scopeKind": "flow", "scopeId": format!("{}-s{}", self.sessionId, sample.socketCookie),
                    "processInstanceId": if sameOwner { processInstanceId.clone() } else { None }, "appId": null,
                    "intervalStart": previous.observedAt, "intervalEnd": sample.observedAt,
                    "intervalStartNs": previous.monotonicNs.map(|n| n.to_string()),
                    "intervalEndNs": sample.monotonicNs.map(|n| n.to_string()),
                    "sampleStart": previous.sampleIndex.to_string(), "sampleEnd": sample.sampleIndex.to_string(),
                    "sentBytes": sentBytes.to_string(), "receivedBytes": receivedBytes.to_string(),
                    "elapsedNs": elapsedNs.map(|n| n.to_string()),
                    "measurementBasis": self.measurement.byteBasis,
                    "attributionState": if sameOwner { "observed" } else { "unknown" },
                    "completenessState": if contiguous { "observed" } else { "partial" },
                    "timingState": if elapsedNs.is_some() { "observed" } else { "unavailable" }
                }));
            }
        }
        if let Some(id) = processInstanceId {
            self.processes.insert(id.clone(), json!({"processInstanceId": id, "processId": sample.ownerPid,
                "collectorSessionId": self.sessionId, "nativeStartedAt": sample.processStartedNs.to_string(),
                "nativeTimeBasis": self.measurement.processTimeBasis, "executableRef": null, "appId": null,
                "observedAt": sample.observedAt, "identityState": "partial"}));
        }
        self.lastSample = Some(sample.sampleIndex);
        self.counters.insert(sample.socketCookie, sample);
        self.state = "running".into();
        if let Some(value) = &observation {
            // ponytail: bounded in-memory window; add durable history when retention is implemented.
            if self.observations.len() == maxObservations {
                self.observations.pop_front();
                self.evictedCount += 1;
            }
            self.observations.push_back(value.clone());
        }
        Ok(observation)
    }

    pub fn completeSample(
        &mut self,
        sampleIndex: u64,
        missedUpdates: u64,
        missedOwners: u64,
    ) -> Result<(), String> {
        if let Some(health) = &self.nativeHealth {
            let previousSample = health["sampleIndex"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap();
            let previousUpdates = health["missedUpdates"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap();
            let previousOwners = health["missedOwners"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap();
            if sampleIndex != previousSample + 1
                || missedUpdates < previousUpdates
                || missedOwners < previousOwners
            {
                return Err("Invalid health progression".into());
            }
        }
        self.nativeHealth = Some(
            json!({"sampleIndex": sampleIndex.to_string(), "missedUpdates": missedUpdates.to_string(), "missedOwners": missedOwners.to_string()}),
        );
        self.state = if missedUpdates > 0 || missedOwners > 0 {
            "degraded"
        } else {
            "running"
        }
        .into();
        Ok(())
    }

    pub fn stop(&mut self, failed: bool) {
        self.state = if failed { "failed" } else { "stopped" }.into();
    }

    pub fn getStatus(&self) -> Value {
        json!({"collectorSessionId": self.sessionId, "state": self.state, "sequence": self.sequence.to_string(),
            "capabilities": {"queryUsage": true, "listProcesses": true, "listApps": false,
                "queryConnections": false, "applyPolicy": false, "reason": "Observation-only collector; app identity and endpoints unavailable"},
            "measurementBasis": self.measurement.byteBasis, "loss": self.nativeHealth.clone().unwrap_or_else(|| json!({"missedUpdates": null, "missedOwners": null,
                "reason": "Collector loss diagnostics are not present in this data stream"})),
            "counterResetCount": self.resetCount.to_string(), "sampleGapCount": self.gapCount.to_string(),
            "evictedObservationCount": self.evictedCount.to_string(), "retainedObservationCount": self.observations.len(),
            "historyState": if self.evictedCount > 0 { "partial" } else { "observed" },
            "baselineRule": "First sample and counter resets produce no measured usage"})
    }

    pub fn listProcesses(&self) -> Value {
        json!(self.processes.values().collect::<Vec<_>>())
    }

    pub fn queryUsage(&self, processInstanceId: Option<&str>) -> Value {
        let selected: Vec<_> = self
            .observations
            .iter()
            .filter(|row| {
                processInstanceId.is_none_or(|id| row["processInstanceId"].as_str() == Some(id))
            })
            .collect();
        // u128 holds the sum of the bounded window's u64 deltas without overflow.
        let sentBytes: u128 = selected
            .iter()
            .map(|row| row["sentBytes"].as_str().unwrap().parse::<u128>().unwrap())
            .sum();
        let receivedBytes: u128 = selected
            .iter()
            .map(|row| {
                row["receivedBytes"]
                    .as_str()
                    .unwrap()
                    .parse::<u128>()
                    .unwrap()
            })
            .sum();
        json!({"measurementBasis": self.measurement.byteBasis, "selection": "retainedWindow", "processInstanceId": processInstanceId,
            "collectorState": self.state, "collectorLoss": self.getStatus()["loss"],
            "sentBytes": if selected.is_empty() { None } else { Some(sentBytes.to_string()) },
            "receivedBytes": if selected.is_empty() { None } else { Some(receivedBytes.to_string()) }, "observations": selected,
            "unavailableReason": if selected.is_empty() { Some("No consecutive counter samples in selected window") } else { None },
            "coverage": "Observed socket-hook deltas; not device totals or application payload bytes",
            "retentionPartial": self.evictedCount > 0})
    }

    pub fn snapshot(&self) -> Value {
        json!({"schemaVersion": "0", "status": self.getStatus(), "processes": self.listProcesses(), "usage": self.queryUsage(None)})
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    fn sample(index: u64, cookie: u64, pid: u32, start: u64, sent: u64) -> counterSample {
        counterSample {
            sampleIndex: index,
            socketCookie: cookie,
            ownerPid: pid,
            processStartedNs: start,
            identityState: "observed".into(),
            sentBytes: sent,
            receivedBytes: sent,
            monotonicNs: None,
            observedAt: None,
        }
    }
    #[test]
    fn sampleDebugOmitsRawObservationEvidence() {
        let mut record = sample(123456789, 729381746, 456789, 918273645, 314159265);
        record.identityState = "sensitive-unvalidated-marker".into();
        record.monotonicNs = Some(271828182);
        record.observedAt = Some("2026-10-24T12:34:56Z".into());
        let output = format!("{record:?}");
        for secret in [
            "123456789",
            "729381746",
            "456789",
            "918273645",
            "314159265",
            "271828182",
            "2026-10-24T12:34:56Z",
            "sensitive-unvalidated-marker",
        ] {
            assert!(
                !output.contains(secret),
                "Sample Debug exposed private evidence"
            );
        }
        assert_eq!(record.ownerPid, 456789);
        assert_eq!(record.sentBytes, 314159265);
    }
    #[test]
    fn accountingAndTrustBoundary() {
        let mut core = observationCore::new(
            "check".into(),
            measurementContext {
                byteBasis: "syntheticHookLengthV1".into(),
                processTimeBasis: "syntheticClockV1".into(),
            },
        )
        .unwrap();
        assert!(core.ingest(sample(0, 1, 42, 100, 999)).unwrap().is_none());
        assert!(core.queryUsage(None)["sentBytes"].is_null());
        let second = sample(1, 1, 42, 100, 1009);
        let row = core.ingest(second.clone()).unwrap().unwrap();
        assert_eq!(row["sentBytes"], "10");
        assert!(core.ingest(second).unwrap().is_none());
        assert!(core.ingest(sample(1, 1, 42, 100, 1010)).is_err());
        assert!(core.ingest(sample(2, 1, 42, 200, 1010)).is_err());
        core.ingest(sample(1, 2, 42, 200, 5)).unwrap(); // Reused PID, separate lifetime/socket.
        core.ingest(sample(2, 2, 42, 200, 25)).unwrap();
        assert_eq!(core.listProcesses().as_array().unwrap().len(), 2);
        assert_eq!(core.queryUsage(None)["sentBytes"], "30");
        assert_eq!(core.queryUsage(Some("check-p42-100"))["sentBytes"], "10");
        assert!(core.ingest(sample(3, 1, 42, 100, 1)).unwrap().is_none());
        let gap = core.ingest(sample(5, 1, 42, 100, 4)).unwrap().unwrap();
        assert_eq!(gap["sentBytes"], "3");
        assert_eq!(gap["completenessState"], "partial");
        let mut shared = sample(6, 1, 0, 0, 8);
        shared.identityState = "shared".into();
        assert!(core.ingest(shared).unwrap().unwrap()["processInstanceId"].is_null());
        assert!(core.ingest(sample(7, 1, 42, 100, 9)).is_err());
        assert_eq!(core.getStatus()["counterResetCount"], "1");
        assert!(core.getStatus()["loss"]["missedUpdates"].is_null());
        assert!(core.ingest(sample(7, 0, 42, 100, 9)).is_err());
        core.stop(true);
        assert_eq!(core.getStatus()["state"], "failed");
    }
    #[test]
    fn precisionClocksAndRetention() {
        let mut core = observationCore::new(
            "clock".into(),
            measurementContext {
                byteBasis: "syntheticHookLengthV1".into(),
                processTimeBasis: "syntheticClockV1".into(),
            },
        )
        .unwrap();
        let mut first = sample(0, 1, 1, 1, 0);
        first.monotonicNs = Some(1);
        first.observedAt = Some("2026-10-07T00:00:00Z".into());
        core.ingest(first.clone()).unwrap();
        let mut next = first.clone();
        next.sampleIndex = 1;
        next.sentBytes = u64::MAX;
        assert!(core.ingest(next.clone()).is_err());
        next.monotonicNs = Some(2);
        let row = core.ingest(next).unwrap().unwrap();
        assert_eq!(row["sentBytes"], u64::MAX.to_string());
        assert_eq!(row["elapsedNs"], "1");
        let mut core = observationCore::new(
            "retention".into(),
            measurementContext {
                byteBasis: "syntheticHookLengthV1".into(),
                processTimeBasis: "syntheticClockV1".into(),
            },
        )
        .unwrap();
        for index in 0..=4100 {
            core.ingest(sample(index, 1, 1, 1, index)).unwrap();
        }
        assert_eq!(core.getStatus()["retainedObservationCount"], 4096);
        assert_eq!(core.getStatus()["evictedObservationCount"], "4");
        assert_eq!(core.queryUsage(None)["sentBytes"], "4096");
    }
}
