# Successful exec observations

Enable `trafficObserve` and explicitly call `observe::executions::openExecutionObservation` with an open Linux cgroup-v2 directory. This opens a separate BPF source. Opening a traffic observation does not open exec observation, and this source does not attach network programs. Native authorization, compatible BPF/CO-RE support and libbpf build prerequisites apply. Windows/macOS return `Unsupported`.

### Open an observer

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

## Scope and measurement

The successful `sched_process_exec` hook filters current-task membership in the selected cgroup subtree before retaining identity. Each row records an initial PID-namespace TGID, the group leader's native `start_boottime` nanoseconds and the number of successful hooks observed for that key since attachment. Same-file re-exec increments the count. No path, argument, signer, script, exit or socket ownership evidence is collected. These nanoseconds cannot be equated with procfs start ticks. `Debug` redacts record identity.

**Capacity and errors.** There are at most 16,384 native keys. Exited rows remain until close, so a long-running observer can fill. Sticky scope-check, native-identity-read and map-update/counter-overflow diagnostics remain visible for the acquisition lifetime; any flag defeats continuity inference. An absent row means unknown. Each read accepts 1..=16,384 output records, reports truncation and a monotonic query envelope, and fails on malformed native data or iteration errors. Reads are sequential, not atomic snapshots. Native loading/reads have no hard cancellation guarantee.

**Session identity.** `sameSession` compares opaque process-local acquisition identity. Reopening creates a new identity even for the same cgroup. It establishes neither native liveness nor continuous scope membership. Existing processes have unknown pre-attachment history; tasks can leave the subtree, exec outside it and re-enter without those execs appearing here. A matching count does not prove unchanged code, executable trust or absence of an exec after the read.

**Use observations as invalidation evidence** when designing policy retirement. This API does not grant, revoke or synchronize enforcement. A complete executable-bound policy needs authoritative scope/lifecycle handling, image sampling/revalidation, loss retirement and defined inherited/transferred/existing-flow behavior. Consumers own service supervision and approval UX. `close`/drop release the owned native link and maps; live kernel attachment, crash cleanup and quiescence require separate native qualification.

## Conservative policy retirement

`snapshot.guard(processId, processStartedNs)` baselines a positive observed count for that acquisition. `executionGuard::retireIfChanged` accepts a later `Ok(&snapshot)` or the original `Err(error)` from a failed read. Changed/decreased counts, missing identity, diagnostic flags, truncation, acquisition changes and overlapping/replayed/out-of-order query envelopes permanently retire the guard. SDK observation close/drop marks the acquisition closed before releasing native resources, so retained snapshots cannot establish a new guard and existing guards report retirement. This local flag is not native quiescence proof. Native errors are returned after retirement is latched. `invalidate` also retires permanently when external lifecycle evidence becomes unavailable. Dropping a guard supplies no policy/native cleanup. `false` means only that an ordered sample contained no invalidation evidence; it supplies no authorization or uninterrupted scope guarantee.

### Withdraw policy and reconcile native state

With `hostPolicy,trafficObserve`, `control::executions::retireExecutionPolicy` joins that latch to an existing request-revocation handle, publication state and caller's native retirement callback. On retirement it first closes the request gate and withdraws publication at the existing revision watermark, then attempts native reconciliation. Observation and native-retirement errors are both retained. A callback panic cannot undo prior withdrawal; no unwind containment or native rollback is supplied. An already retired guard requests reconciliation again on subsequent explicit calls, so the callback must be idempotent and ambiguous failures must be inspected before retrying.

Hold the same native-scope/grant/writer synchronization through the call. Pass unavailable evidence on process exit, unknown membership or source failure. The guard does not itself observe exits or cgroup migration. Regrant requires fresh native image/scope validation, approval, request session and publication revision. This helper supplies conservative retirement ordering, not an atomic exec/enforcement barrier or a durable authority.

## Retained process and image checks

With `hostPolicy,trafficObserve,processInfo`, `control::executionScope::executionScope` retains a process handle, sampled executable reference and exec guard together. Construction checks that handle and image name the same native process identity, that the guard remains usable, and that the process is running with the sampled file. Retained executable references currently require Linux.

The exec guard's association with that process must be established by the trusted caller. Construction requires `executionProcessBinding::sameProcessInstance`; `unknown` is rejected. This is an explicit caller assertion, not SDK verification. In particular, initial PID-namespace exec identities cannot be joined to process-handle PIDs by numeric equality, and boot-time nanoseconds cannot be equated with procfs ticks. Automatic authoritative association remains unimplemented.

`check` adds retained-lifetime and executable-file checks to the guard's invalidation rules. Exit, changed file, changed exec evidence or any native read/comparison failure permanently retire the scope. Failures retain their original errors rather than becoming successful exit reports. A false result reports no sampled invalidation. Sequential checks can race with later exec, file or membership changes; they supply no continuous enforcement or signer/content validation.

`retirePolicy` applies these checks and reuses the request-gate/publication withdrawal and native-callback ordering above. `invalidate` handles external membership or authorization loss. `close`/drop release references only; the caller must coordinate native policy retirement. No service, worker, automatic regrant or durable authority is supplied.

## Pidfd-associated observations

With `trafficObserve,processInfo`, `openProcessExecutionObservation(scope, processHandle)` consumes the retained handle and opens a separate Linux task-storage source. The kernel cell is selected through a close-on-exec duplicate of that pidfd, so association does not reopen or compare numeric PIDs, translate namespaces or round start times. `process()` borrows the exact retained handle supplied to this acquisition. Windows/macOS return `Unsupported`; native task-storage/BTF/tracepoint availability and permissions are required, with no fallback to numeric-PID association.

The source creates one zero-initialized cell before attaching. Event handling never creates cells for unrelated tasks or follows forked children. Until a successful in-scope exec is observed, `read()` returns an empty snapshot: history is unknown, not generation zero. Subsequent reads contain at most one native exec sample with the existing initial-PID-namespace/boot-time basis. These fields remain distinct from the process handle's metadata even though native storage associates the underlying task.

**Invalidation.** Scope-check failure, an observed exec outside the selected subtree, native identity failure or overflow latches diagnostics. Exit, missing task storage, malformed data and read failures permanently invalidate this acquisition and its guards; native errors remain errors. Nonleader exec can replace the native task and lose storage: that is unavailable evidence, never an implicit rebind. Reads and acquisition are synchronous, with no hard cancellation guarantee. Resources remain owned until close/drop, which invalidates guards before releasing the link, maps and descriptors.

This API supplies associated counter observations. It does not yet construct an automatically associated `executionScope` or bracket executable-image capture. Image validation, continuous membership, signer/content trust, atomic enforcement and inherited/transferred/existing-flow policy remain separate requirements. Source compilation and ordinary parser/helper checks do not establish verifier acceptance, live event delivery or crash cleanup.
