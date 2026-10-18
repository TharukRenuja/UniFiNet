use unifinet::{counterSample, measurementContext, observationCore};

fn main() -> Result<(), String> {
    let mut engine = observationCore::new(
        "example-session".into(),
        measurementContext {
            byteBasis: "syntheticCounterV1".into(),
            processTimeBasis: "syntheticClockV1".into(),
        },
    )?;
    let mut sample = counterSample {
        sampleIndex: 0,
        socketCookie: 1,
        ownerPid: 42,
        processStartedNs: 100,
        identityState: "observed".into(),
        sentBytes: 1000,
        receivedBytes: 2000,
        monotonicNs: None,
        observedAt: None,
    };
    assert!(engine.ingest(sample.clone())?.is_none());
    sample.sampleIndex = 1;
    sample.sentBytes += 20;
    sample.receivedBytes += 40;
    engine.ingest(sample)?;
    let usage = engine.queryUsage(None);
    assert_eq!(usage["sentBytes"], "20");
    assert_eq!(usage["receivedBytes"], "40");
    println!("{usage}");
    Ok(())
}
