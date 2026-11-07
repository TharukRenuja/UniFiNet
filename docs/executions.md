# Successful exec observations

Enable `trafficObserve` and explicitly call `observe::executions::openExecutionObservation` with an open Linux cgroup-v2 directory. This opens a separate BPF source. Opening a traffic observation does not open exec observation, and this source does not attach network programs. Native authorization, compatible BPF/CO-RE support and libbpf build prerequisites apply. Windows/macOS return `Unsupported`.

```rust,no_run
use std::{fs::File, io};
use unifinet::observe::executions::openExecutionObservation;

fn read(scope: &File) -> io::Result<()> {
    let observer = openExecutionObservation(scope)?;
    let snapshot = observer.read(256)?;
    println!("records={} truncated={}", snapshot.records.len(), snapshot.truncated);
    observer.close();
    Ok(())
}
```

The successful `sched_process_exec` hook filters current-task membership in the selected cgroup subtree before retaining identity. Each row records an initial PID-namespace TGID, the group leader's native `start_boottime` nanoseconds and the number of successful hooks observed for that key since attachment. Same-file re-exec increments the count. No path, argument, signer, script, exit or socket ownership evidence is collected. These nanoseconds cannot be equated with procfs start ticks. `Debug` redacts record identity.

There are at most 16,384 native keys. Exited rows remain until close, so a long-running observer can fill. Sticky scope-check, native-identity-read and map-update/counter-overflow diagnostics remain visible for the acquisition lifetime; any flag defeats continuity inference. An absent row means unknown. Each read accepts 1..=16,384 output records, reports truncation and a monotonic query envelope, and fails on malformed native data or iteration errors. Reads are sequential, not atomic snapshots. Native loading/reads have no hard cancellation guarantee.

`sameSession` compares opaque process-local acquisition identity. Reopening creates a new identity even for the same cgroup. It establishes neither native liveness nor continuous scope membership. Existing processes have unknown pre-attachment history; tasks can leave the subtree, exec outside it and re-enter without those execs appearing here. A matching count does not prove unchanged code, executable trust or absence of an exec after the read.

Use observations as invalidation evidence when designing policy retirement. This API does not grant, revoke or synchronize enforcement. A complete executable-bound policy needs authoritative scope/lifecycle handling, image sampling/revalidation, loss retirement and defined inherited/transferred/existing-flow behavior. Consumers own service supervision and approval UX. `close`/drop release the owned native link and maps; live kernel attachment, crash cleanup and quiescence require separate native qualification.
