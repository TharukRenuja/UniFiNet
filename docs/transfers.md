# Resume file transfers

Use `sftp` or `ftps` for the relevant protocol client. The application owns credentials, remote paths, trusted checkpoints, byte limits, and deadlines.

## Before resuming

**Verify the object and the existing prefix.** Use trusted application metadata or content hashes. A path, size, modification time, or offset alone cannot establish content identity. After a timeout or ambiguous completion, reconcile the remote content before retrying.

## SFTP

### Download

1. Reconnect over SSH with pinned host trust and authenticate.
2. Call `startSftp`, keep the `sftpConnection` alive, and open the remote file.
3. Seek to `SeekFrom::Start(offset)` with Tokio's `AsyncSeekExt::seek`, then read the bounded suffix under a deadline.
4. Append the suffix to the verified local prefix and explicitly close the remote file.

### Upload

Use `session.open_with_flags(path, OpenFlags::WRITE)`, seek to the confirmed offset, write the suffix, then flush and close.

**Omit `CREATE`, `TRUNCATE`, and `APPEND`** for an offset resume. `session.create` truncates an existing file. `session.write` starts at byte zero and can leave an existing tail.

An acknowledged close does not establish crash durability. Use a temporary remote object and explicit publication when the server supports the replacement semantics your app needs.

## FTPS

1. Complete encrypted setup and login, then select binary transfer mode.
2. Check server restart support and call `resume_transfer(offset)` before the intended transfer.
3. Finalize the transfer response under the operation deadline.
