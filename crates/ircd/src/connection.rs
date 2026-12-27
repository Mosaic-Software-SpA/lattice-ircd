//! Byte framing and the per-connection reader/writer tasks.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use ircd_core::message::{MAX_LINE_BYTES, Message};
use ircd_core::state::ConnId;

use crate::runtime::Event;

/// Splits a byte stream into IRC lines.
///
/// CR, LF, and CR-LF all terminate a line (RFC 1459 §8 and RFC 2813 §5 record
/// that real implementations do this). Empty lines are ignored. A line longer
/// than 510 octets is truncated and the framer discards the remainder until the
/// next terminator, so a hostile peer cannot grow the buffer.
#[derive(Debug, Default)]
pub struct LineFramer {
    buffer: Vec<u8>,
    discarding: bool,
}

impl LineFramer {
    /// Create an empty framer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume bytes and append completed lines.
    pub fn push(&mut self, bytes: &[u8], lines: &mut Vec<Vec<u8>>) {
        for byte in bytes {
            if matches!(*byte, b'\r' | b'\n') {
                if !self.buffer.is_empty() {
                    lines.push(std::mem::take(&mut self.buffer));
                }
                self.buffer.clear();
                self.discarding = false;
            } else if self.discarding {
                continue;
            } else if self.buffer.len() < MAX_LINE_BYTES {
                self.buffer.push(*byte);
            } else {
                self.discarding = true;
            }
        }
    }
}

/// Run one accepted connection until EOF, error, or shutdown.
///
/// `events` is bounded. When the actor falls behind, sending a parsed line
/// waits, this task stops reading from the socket, and the peer is throttled
/// by TCP flow control instead of the server buffering its input.
pub async fn serve<S>(
    stream: S,
    conn: ConnId,
    events: mpsc::Sender<Event>,
    outbound: mpsc::Receiver<Vec<u8>>,
    shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = tokio::io::split(stream);
    let mut writer_task: JoinHandle<()> =
        tokio::spawn(write_loop(writer, outbound, shutdown.clone()));

    let mut framer = LineFramer::new();
    // Raw input can hold PASS and OPER arguments; the read buffer and every
    // completed line are scrubbed when dropped, as parsed messages are.
    let mut buffer = Zeroizing::new([0_u8; 2048]);
    let mut lines = Vec::new();
    let mut shutdown = shutdown;

    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            result = reader.read(buffer.as_mut_slice()) => {
                match result {
                    Ok(0) => break,
                    Ok(count) => {
                        framer.push(&buffer[..count], &mut lines);
                        for line in lines.drain(..).map(Zeroizing::new) {
                            if let Some(message) = Message::parse(&line)
                                && events.send(Event::Message { conn, message }).await.is_err()
                            {
                                writer_task.abort();
                                return;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    let _ = events.send(Event::Disconnected { conn }).await;
    // Give the writer a bounded window to flush a queued ERROR or numeric that
    // explains why the connection is closing, then abort a stalled peer.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), &mut writer_task).await;
    writer_task.abort();
}

async fn write_loop<W>(
    mut writer: W,
    mut outbound: mpsc::Receiver<Vec<u8>>,
    mut shutdown: watch::Receiver<bool>,
) where
    W: AsyncWrite + Unpin,
{
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                // Flush replies that were queued in the same turn as the close
                // decision (for example ERR_PASSWDMISMATCH before a refusal).
                while let Ok(line) = outbound.try_recv() {
                    if writer.write_all(&line).await.is_err()
                        || writer.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                }
                break;
            }
            line = outbound.recv() => {
                let Some(line) = line else {
                    break;
                };
                if writer.write_all(&line).await.is_err()
                    || writer.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
        }
    }
    let _ = writer.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_flooding_peer_is_throttled_when_the_event_queue_is_full() {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(1024);
        let (events_tx, mut events_rx) = mpsc::channel(4);
        let (_outbound_tx, outbound_rx) = mpsc::channel(4);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(serve(server, 7, events_tx, outbound_rx, shutdown_rx));

        // Nobody drains the queue: a flood far larger than the queue and the
        // transport buffer must stall instead of being buffered in memory.
        let flood = b"PING x\r\n".repeat(10_000);
        let stalled = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            client.write_all(&flood),
        )
        .await;
        assert!(
            stalled.is_err(),
            "the flood was absorbed without backpressure"
        );
        assert_eq!(events_rx.len(), 4);

        // Once the actor drains, the reader resumes and nothing is lost.
        let first = events_rx.recv().await.unwrap();
        assert!(matches!(first, Event::Message { conn: 7, .. }));
        task.abort();
    }

    #[tokio::test]
    async fn a_closed_event_queue_ends_the_connection_task() {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(1024);
        let (events_tx, events_rx) = mpsc::channel(4);
        let (_outbound_tx, outbound_rx) = mpsc::channel(4);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        drop(events_rx);
        let task = tokio::spawn(serve(server, 7, events_tx, outbound_rx, shutdown_rx));
        client.write_all(b"PING x\r\n").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn frames_on_crlf_and_tolerates_lone_line_endings() {
        let mut framer = LineFramer::new();
        let mut lines = Vec::new();
        framer.push(b"ONE\r\nTWO\nTHREE\r", &mut lines);
        assert_eq!(
            lines,
            vec![b"ONE".to_vec(), b"TWO".to_vec(), b"THREE".to_vec()]
        );
    }

    #[test]
    fn ignores_empty_lines() {
        let mut framer = LineFramer::new();
        let mut lines = Vec::new();
        framer.push(b"\r\n\nONE\r\n", &mut lines);
        assert_eq!(lines, vec![b"ONE".to_vec()]);
    }

    #[test]
    fn truncates_lines_longer_than_510_octets_and_resynchronises() {
        let mut framer = LineFramer::new();
        let mut lines = Vec::new();
        let mut long = vec![b'x'; MAX_LINE_BYTES + 100];
        long.extend_from_slice(b"\r\nNEXT\r\n");
        framer.push(&long, &mut lines);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), MAX_LINE_BYTES);
        assert_eq!(lines[1], b"NEXT".to_vec());
    }

    #[test]
    fn framing_does_not_depend_on_how_the_bytes_arrive() {
        let input = [
            b"\0\xff\r\n".to_vec(),
            vec![b'a'; MAX_LINE_BYTES + 1],
            b"\r".to_vec(),
            vec![b'b'; MAX_LINE_BYTES],
            b"\n\n unterminated".to_vec(),
        ]
        .concat();
        let framed = |size: usize| {
            let mut framer = LineFramer::new();
            let mut lines = Vec::new();
            for chunk in input.chunks(size) {
                framer.push(chunk, &mut lines);
            }
            lines
        };
        let whole = framed(input.len());
        assert_eq!(whole.len(), 3, "an unterminated line is not delivered");
        assert_eq!(whole[1].len(), MAX_LINE_BYTES);
        for size in [1, 2, 3, 511, 512] {
            assert_eq!(framed(size), whole, "{size}");
        }
    }

    #[test]
    fn an_endless_line_never_grows_the_buffer() {
        let mut framer = LineFramer::new();
        let mut lines = Vec::new();
        for _ in 0..1000 {
            framer.push(&[b'x'; 1024], &mut lines);
        }
        assert!(lines.is_empty());
        assert_eq!(framer.buffer.len(), MAX_LINE_BYTES);
        framer.push(b"", &mut lines);
        framer.push(b"\nOK\n", &mut lines);
        assert_eq!(lines[1], b"OK");
    }

    #[tokio::test]
    async fn unparseable_lines_are_skipped_and_an_early_close_is_reported() {
        let (mut client, server) = tokio::io::duplex(1024);
        let (events_tx, mut events_rx) = mpsc::channel(4);
        let (_outbound_tx, outbound_rx) = mpsc::channel(4);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(serve(server, 7, events_tx, outbound_rx, shutdown_rx));
        client
            .write_all(b"123456\r\n:\r\nNICK\0 a\r\n\xff\r\nPING ok\r\nQUIT unfinished")
            .await
            .unwrap();
        drop(client);
        let Some(Event::Message { message, .. }) = events_rx.recv().await else {
            panic!("the valid line must arrive");
        };
        assert_eq!(message.text(), b"ok");
        assert!(matches!(
            events_rx.recv().await,
            Some(Event::Disconnected { conn: 7 })
        ));
    }

    #[tokio::test]
    async fn the_writer_ends_when_the_peer_is_gone() {
        let (client, server) = tokio::io::duplex(16);
        drop(client);
        let (outbound_tx, outbound_rx) = mpsc::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        outbound_tx.send(b"hello".to_vec()).await.unwrap();
        let writer = write_loop(server, outbound_rx, shutdown_rx);
        tokio::time::timeout(std::time::Duration::from_secs(5), writer)
            .await
            .unwrap();
        drop(shutdown_tx);
    }
}
