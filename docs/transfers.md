# Resuming transfers

Unifinet exposes the maintained FTPS and SFTP clients. Consumers choose remote paths, credentials, checkpoints, byte limits and operation deadlines. No automatic retry or local checkpoint storage is started.

## SFTP

Keep sftpConnection alive while using its session and files. To resume a download after reconnecting, establish a new SSH connection with pinned host trust, authenticate it, call startSftp, open the remote file and use Tokio AsyncSeekExt::seek with SeekFrom::Start(offset). Read the suffix with an explicit byte limit and deadline, append it to the verified local prefix, then explicitly close the file. A positive absolute offset is a byte position, not a request to append.

For a resumed upload, use session.open_with_flags(path, OpenFlags::WRITE), then seek to the confirmed offset, write only the suffix, flush and explicitly close. Avoid CREATE, TRUNCATE and APPEND for this operation: they can replace data or change offset semantics. session.create truncates an existing file. session.write starts writing at byte zero and does not truncate an existing tail; it is unsuitable for an offset resume.

Before resuming, verify that the remote object and local prefix still match your intended version, using application-owned trusted metadata or hashes. A path, size, modification time or offset alone does not prove content identity or exclude concurrent changes. A timed-out write may already have reached the server; reconcile remote content before retrying. An acknowledged write/close does not by itself establish crash-durable storage. Use a temporary remote object and a supported explicit publication step when your application requires replacement semantics.

The local SFTP fixture verifies a 137-byte checkpoint, fresh authenticated connections, download reconstruction, an upload preserving the existing prefix, explicit file close and SSH owner cleanup. It does not simulate a remote filesystem crash, concurrent writers or an uncertain write acknowledgement. Run cargo test --locked --offline --no-default-features --features sftp --test sftp.

## FTPS

After encrypted setup and explicit login, select binary transfer mode before byte offsets. Use the exposed resume_transfer(offset) before the intended transfer, enforce its deadline and finalize the transfer response. The existing FTPS fixture covers a resumed download at byte 513. Server restart support and remote content identity must still be checked by the consumer; failed commands or ambiguous completion must not trigger blind retries.
