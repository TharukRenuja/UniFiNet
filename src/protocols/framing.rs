//! Bounded four-byte big-endian length framing for caller-owned async byte streams.
#![allow(non_snake_case, non_camel_case_types)]
use std::{
    fmt, io,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
/// Sequential framed I/O. A partial/error/cancelled operation invalidates this wrapper and drops its transport value.
/// No authentication, serialization, retries, multiplexing or background task is supplied.
pub struct framedStream<stream> {
    transport: Option<stream>,
    maxFrameBytes: usize,
}
impl<stream> fmt::Debug for framedStream<stream> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("framedStream")
            .field("maxFrameBytes", &self.maxFrameBytes)
            .field("available", &self.transport.is_some())
            .finish()
    }
}
/// Consumes an already connected stream, without reading, writing or authenticating it.
/// Frame limits are1..=1MiB; zero-length messages are permitted. Invalid limits drop the stream.
/// Inspect/authenticate native peers before wrapping; frame boundaries confer no authorization.
/// Supply an exclusively owned transport for native close-on-failure behavior; dropping a
/// borrowed/shared transport value cannot force external holders to close their resource.
pub fn newFramedStream<stream>(
    transport: stream,
    maxFrameBytes: usize,
) -> io::Result<framedStream<stream>> {
    validateFrameLimit(maxFrameBytes)?;
    Ok(framedStream {
        transport: Some(transport),
        maxFrameBytes,
    })
}
fn deadline(timeout: Duration) -> io::Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Frame timeout must be positive and representable",
            )
        })
}
fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "Framed stream is closed after a failed or cancelled operation",
    )
}
fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Frame operation deadline expired")
}
impl<stream: AsyncRead + Unpin> framedStream<stream> {
    /// Reads exactly one bounded frame. EOF, oversized length, I/O failure or deadline closes
    /// the wrapper and drops its transport value; callers cannot resume through this wrapper.
    /// Dropping a polled operation also invalidates it. An unpolled future performs no operation.
    pub async fn readFrame(&mut self, timeout: Duration) -> io::Result<Vec<u8>> {
        let deadline = deadline(timeout)?;
        if Instant::now() >= deadline {
            return Err(expired());
        }
        let mut transport = self.transport.take().ok_or_else(unavailable)?;
        let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
            let mut header = [0; 4];
            transport.read_exact(&mut header).await?;
            let length = u32::from_be_bytes(header) as usize;
            if length > self.maxFrameBytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Incoming frame exceeds configured limit",
                ));
            }
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(length).map_err(io::Error::other)?;
            bytes.resize(length, 0);
            transport.read_exact(&mut bytes).await?;
            Ok(bytes)
        })
        .await;
        if Instant::now() >= deadline {
            return Err(expired());
        }
        let bytes = result.map_err(|_| expired())??;
        self.transport = Some(transport);
        Ok(bytes)
    }
}
impl<stream: AsyncWrite + Unpin> framedStream<stream> {
    /// Writes length and payload, then flushes. Success means local stream acceptance,
    /// not peer receipt/application commit. No automatic retry after partial writes.
    /// Invalid caller length/deadline preserves the wrapper; transport failures invalidate it.
    pub async fn writeFrame(&mut self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        let deadline = deadline(timeout)?;
        if bytes.len() > self.maxFrameBytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Outgoing frame exceeds configured limit",
            ));
        }
        if Instant::now() >= deadline {
            return Err(expired());
        }
        let mut transport = self.transport.take().ok_or_else(unavailable)?;
        let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
            transport
                .write_all(&(bytes.len() as u32).to_be_bytes())
                .await?;
            transport.write_all(bytes).await?;
            transport.flush().await
        })
        .await;
        if Instant::now() >= deadline {
            return Err(expired());
        }
        result.map_err(|_| expired())??;
        self.transport = Some(transport);
        Ok(())
    }
}

fn validateFrameLimit(maxFrameBytes: usize) -> io::Result<()> {
    if !(1..=1048576).contains(&maxFrameBytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Frame limit must be1..=1MiB",
        ));
    }
    Ok(())
}

#[cfg(feature = "framingDuplex")]
pub use bytes::Bytes;
#[cfg(feature = "framingDuplex")]
pub use futures_util::{SinkExt, StreamExt};
#[cfg(feature = "framingDuplex")]
pub use tokio_util::codec::{Framed, LengthDelimitedCodec};
/// Native full-duplex Stream/Sink framing with the same four-byte wire format.
/// No task/runtime/deadline is started. Native split() allows independent read/write futures.
/// Unlike framedStream, cancellation retains native buffered state rather than invalidating
/// the transport: cancelled sends can remain buffered/delivery-uncertain. Do not blindly retry.
/// Drop both split halves to release their transport. Native Debug/buffer APIs may expose data.
/// These are initial limits; changing the returned native codec can alter them.
#[cfg(feature = "framingDuplex")]
pub fn createDuplexFraming<stream: AsyncRead + AsyncWrite>(
    transport: stream,
    maxFrameBytes: usize,
) -> io::Result<Framed<stream, LengthDelimitedCodec>> {
    validateFrameLimit(maxFrameBytes)?;
    let codec = LengthDelimitedCodec::builder()
        .big_endian()
        .length_field_length(4)
        .length_field_offset(0)
        .length_adjustment(0)
        .num_skip(4)
        .max_frame_length(maxFrameBytes)
        .new_codec();
    let mut framed = Framed::with_capacity(transport, codec, maxFrameBytes.clamp(4, 8192));
    framed.set_backpressure_boundary(maxFrameBytes + 4);
    Ok(framed)
}
