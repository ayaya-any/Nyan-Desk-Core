//! Async encrypted framed connection (`SecureConnection`) running over TCP or `ReliableUdpChannel`.
//!
//! Architecture:
//! - Writer side owns an `Arc<Mutex<PriorityFrameQueue>>` + background async flush task so
//!   `send_frame()` is non-blocking, supports `MouseAction::Move` coalescing & keyframe preemption,
//!   and encrypts frames **at flush time** so strict priority reordering never breaks AES-GCM
//!   monotonic sequence numbers.
//! - Reader side (`SecureReader`) runs directly on the caller's async task (`recv_frame().await`),
//!   eliminating any handshake race condition when switching from plaintext to AES-256-GCM.
//! - Dynamic TCP `SO_SNDBUF` sizing (`set_tcp_send_buffer_size`) prevents kernel send buffer bloat
//!   on low-bandwidth connections.

use crate::abr::TransportTelemetry;
use crate::qos::{encode_wire_frame, FrameDecoder, FramingError, PriorityFrameQueue};
use crate::reliable_udp::{ReliableUdpChannel, ReliableUdpReader, ReliableUdpWriter};
use nyan_crypto::{build_frame_aad, Aes256GcmCipher, CryptoError};
use nyan_wire::{MsgType, PacketPriority};
use parking_lot::Mutex;
use socket2::SockRef;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

#[derive(Debug, Error)]
pub enum ConnectionError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("framing error: {0}")]
    Framing(#[from] FramingError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("unknown message type code 0x{0:04X}")]
    UnknownMsgType(u16),
    #[error("connection closed")]
    Closed,
}

#[derive(Debug, Clone)]
pub struct IncomingFrame {
    pub msg_type: MsgType,
    pub payload: Vec<u8>,
}

enum WriterControl {
    EnableEncryption(Aes256GcmCipher),
    SetTcpSendBufferSize(usize),
    Shutdown,
}

struct SharedWriterState {
    queue: Mutex<PriorityFrameQueue>,
    notify: Notify,
    encryption_enabled: AtomicBool,
    closed: AtomicBool,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    in_flight_write_bytes: AtomicUsize,
}

/// Cloneable async writer handle for sending prioritized frames and inspecting backlog/stats.
#[derive(Clone)]
pub struct SecureWriter {
    shared: Arc<SharedWriterState>,
    control_tx: mpsc::UnboundedSender<WriterControl>,
    udp_writer: Option<ReliableUdpWriter>,
    peer_addr: SocketAddr,
    is_udp: bool,
}

impl SecureWriter {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn is_udp(&self) -> bool {
        self.is_udp
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Relaxed)
    }

    pub fn send_frame(&self, msg_type: MsgType, payload: Vec<u8>) -> Result<(), ConnectionError> {
        self.send_frame_with_priority(msg_type, payload, msg_type.priority())
    }

    pub fn send_frame_with_priority(
        &self,
        msg_type: MsgType,
        payload: Vec<u8>,
        priority: PacketPriority,
    ) -> Result<(), ConnectionError> {
        if self.is_closed() {
            return Err(ConnectionError::Closed);
        }
        let encrypt = self.shared.encryption_enabled.load(Ordering::Acquire);
        {
            let mut q = self.shared.queue.lock();
            q.enqueue_with_priority(msg_type, payload, priority, encrypt);
        }
        self.shared.notify.notify_one();
        Ok(())
    }

    /// Sends an explicit plaintext handshake frame (used for `ServerHello` / `ClientHello`).
    pub fn send_plaintext_frame(
        &self,
        msg_type: MsgType,
        payload: Vec<u8>,
    ) -> Result<(), ConnectionError> {
        if self.is_closed() {
            return Err(ConnectionError::Closed);
        }
        {
            let mut q = self.shared.queue.lock();
            q.enqueue_with_priority(msg_type, payload, PacketPriority::Critical, false);
        }
        self.shared.notify.notify_one();
        Ok(())
    }

    /// Transitions outbound traffic to AES-256-GCM encryption for all subsequent `send_frame` calls.
    /// Any previously queued plaintext handshake frame flushes first before the cipher activates.
    pub fn enable_encryption(&self, cipher: Aes256GcmCipher) -> Result<(), ConnectionError> {
        self.shared
            .encryption_enabled
            .store(true, Ordering::Release);
        self.control_tx
            .send(WriterControl::EnableEncryption(cipher))
            .map_err(|_| ConnectionError::Closed)?;
        self.shared.notify.notify_one();
        Ok(())
    }

    /// Dynamically adjusts TCP `SO_SNDBUF` to prevent kernel send buffer bloat on narrow links.
    pub fn set_tcp_send_buffer_size(&self, bytes: usize) {
        if !self.is_udp && !self.is_closed() {
            let _ = self
                .control_tx
                .send(WriterControl::SetTcpSendBufferSize(bytes));
            self.shared.notify.notify_one();
        }
    }

    /// Media & control queued bytes (`Critical + Audio + Video` + transport pending), excluding `Bulk`.
    pub fn media_backlog_bytes(&self) -> usize {
        let q_media = self.shared.queue.lock().media_backlog_bytes();
        let udp_pending = self
            .udp_writer
            .as_ref()
            .map(|u| u.pending_bytes())
            .unwrap_or(0);
        // For UDP, exclude queued bulk bytes so file transfers don't inflate media backlog.
        let in_flight = self.shared.in_flight_write_bytes.load(Ordering::Relaxed);
        q_media.saturating_add(udp_pending).saturating_add(in_flight)
    }

    pub fn bulk_queued_bytes(&self) -> usize {
        self.shared.queue.lock().bulk_queued_bytes()
    }

    pub fn bytes_sent(&self) -> u64 {
        self.shared.bytes_sent.load(Ordering::Relaxed)
    }

    pub fn bytes_received(&self) -> u64 {
        self.shared.bytes_received.load(Ordering::Relaxed)
    }

    pub fn transport_telemetry(&self) -> Option<TransportTelemetry> {
        self.udp_writer.as_ref().map(|u| u.telemetry())
    }

    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        let _ = self.control_tx.send(WriterControl::Shutdown);
        self.shared.notify.notify_waiters();
        if let Some(u) = &self.udp_writer {
            u.close();
        }
    }
}

enum ReaderTransport {
    Tcp(OwnedReadHalf),
    Udp(ReliableUdpReader),
}

/// Async reader half owned by the session loop (eliminates handshake encryption races).
pub struct SecureReader {
    transport: ReaderTransport,
    decoder: FrameDecoder,
    recv_cipher: Option<Aes256GcmCipher>,
    recv_seq: u64,
    read_buf: Vec<u8>,
    shared: Arc<SharedWriterState>,
}

impl SecureReader {
    /// Installs AES-256-GCM decryption for all subsequent frames returned by `recv_frame`.
    pub fn enable_decryption(&mut self, cipher: Aes256GcmCipher) {
        self.recv_cipher = Some(cipher);
        self.recv_seq = 0;
    }

    /// Receives and decodes (and decrypts, once enabled) the next protocol frame.
    /// Unknown optional message types (e.g., future extensions) are transparently skipped after
    /// decrypting/advancing the AEAD sequence counter so forward compatibility is preserved.
    pub async fn recv_frame(&mut self) -> Result<IncomingFrame, ConnectionError> {
        loop {
            while let Some(raw) = self.decoder.next_frame()? {
                let payload = if let Some(cipher) = &self.recv_cipher {
                    let seq = self.recv_seq;
                    self.recv_seq = self.recv_seq.wrapping_add(1);
                    let aad = build_frame_aad(raw.msg_type_code, seq);
                    cipher.decrypt(seq, &aad, &raw.body)?
                } else {
                    raw.body
                };

                if let Some(msg_type) = MsgType::from_code(raw.msg_type_code) {
                    return Ok(IncomingFrame { msg_type, payload });
                }
                // Forward-compatible: unknown message type was already decrypted with its seq, skip it.
                tracing::debug!(code = raw.msg_type_code, "skipping unknown NyanWire message type");
            }

            match &mut self.transport {
                ReaderTransport::Tcp(tcp_rx) => {
                    let n = tcp_rx.read(&mut self.read_buf).await?;
                    if n == 0 {
                        self.shared.closed.store(true, Ordering::SeqCst);
                        return Err(ConnectionError::Closed);
                    }
                    self.shared
                        .bytes_received
                        .fetch_add(n as u64, Ordering::Relaxed);
                    self.decoder.push(&self.read_buf[..n]);
                }
                ReaderTransport::Udp(udp_rx) => {
                    let Some(chunk) = udp_rx.recv_chunk().await else {
                        self.shared.closed.store(true, Ordering::SeqCst);
                        return Err(ConnectionError::Closed);
                    };
                    self.shared
                        .bytes_received
                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    self.decoder.push(&chunk);
                }
            }
        }
    }
}

/// Entrypoint for constructing paired `(SecureReader, SecureWriter)` over TCP or ReliableUDP.
pub struct SecureConnection;

impl SecureConnection {
    pub fn from_tcp(stream: TcpStream) -> io::Result<(SecureReader, SecureWriter)> {
        stream.set_nodelay(true)?;
        {
            let sock_ref = SockRef::from(&stream);
            let _ = sock_ref.set_keepalive(true);
            let _ = sock_ref.set_send_buffer_size(64 * 1024);
            let _ = sock_ref.set_recv_buffer_size(256 * 1024);
        }
        let peer_addr = stream.peer_addr()?;
        let (read_half, write_half) = stream.into_split();

        let shared = Arc::new(SharedWriterState {
            queue: Mutex::new(PriorityFrameQueue::new()),
            notify: Notify::new(),
            encryption_enabled: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            in_flight_write_bytes: AtomicUsize::new(0),
        });
        let (control_tx, control_rx) = mpsc::unbounded_channel();

        let task_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            run_tcp_writer_loop(write_half, task_shared, control_rx).await;
        });

        let reader = SecureReader {
            transport: ReaderTransport::Tcp(read_half),
            decoder: FrameDecoder::new(),
            recv_cipher: None,
            recv_seq: 0,
            read_buf: vec![0u8; 64 * 1024],
            shared: Arc::clone(&shared),
        };
        let writer = SecureWriter {
            shared,
            control_tx,
            udp_writer: None,
            peer_addr,
            is_udp: false,
        };
        Ok((reader, writer))
    }

    pub fn from_udp(channel: ReliableUdpChannel) -> (SecureReader, SecureWriter) {
        let peer_addr = channel.peer_addr();
        let (udp_reader, udp_writer) = channel.split();

        let shared = Arc::new(SharedWriterState {
            queue: Mutex::new(PriorityFrameQueue::new()),
            notify: Notify::new(),
            encryption_enabled: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            in_flight_write_bytes: AtomicUsize::new(0),
        });
        let (control_tx, control_rx) = mpsc::unbounded_channel();

        let task_shared = Arc::clone(&shared);
        let task_udp = udp_writer.clone();
        tokio::spawn(async move {
            run_udp_writer_loop(task_udp, task_shared, control_rx).await;
        });

        let reader = SecureReader {
            transport: ReaderTransport::Udp(udp_reader),
            decoder: FrameDecoder::new(),
            recv_cipher: None,
            recv_seq: 0,
            read_buf: Vec::new(),
            shared: Arc::clone(&shared),
        };
        let writer = SecureWriter {
            shared,
            control_tx,
            udp_writer: Some(udp_writer),
            peer_addr,
            is_udp: true,
        };
        (reader, writer)
    }
}

async fn run_tcp_writer_loop(
    mut write_half: OwnedWriteHalf,
    shared: Arc<SharedWriterState>,
    mut control_rx: mpsc::UnboundedReceiver<WriterControl>,
) {
    let mut send_cipher: Option<Aes256GcmCipher> = None;
    let mut send_seq: u64 = 0;
    let mut last_sndbuf: usize = 64 * 1024;

    loop {
        // Apply pending control commands (without reordering ahead of queued plaintext frames).
        while let Ok(cmd) = control_rx.try_recv() {
            match cmd {
                WriterControl::EnableEncryption(c) => {
                    send_cipher = Some(c);
                    send_seq = 0;
                }
                WriterControl::SetTcpSendBufferSize(sz) => {
                    let clamped = sz.clamp(32 * 1024, 256 * 1024);
                    if clamped.abs_diff(last_sndbuf) >= 16 * 1024 {
                        let sock_ref = SockRef::from(write_half.as_ref());
                        if sock_ref.set_send_buffer_size(clamped).is_ok() {
                            last_sndbuf = clamped;
                        }
                    }
                }
                WriterControl::Shutdown => {
                    let _ = write_half.shutdown().await;
                    shared.closed.store(true, Ordering::SeqCst);
                    return;
                }
            }
        }

        let next = shared.queue.lock().pop_next();
        let Some(frame) = next else {
            if shared.closed.load(Ordering::Relaxed) {
                let _ = write_half.shutdown().await;
                return;
            }
            shared.notify.notified().await;
            continue;
        };

        // Encrypt at flush time if requested and cipher is installed.
        let wire_bytes = if frame.encrypt {
            if send_cipher.is_none() {
                while let Ok(cmd) = control_rx.try_recv() {
                    if let WriterControl::EnableEncryption(c) = cmd {
                        send_cipher = Some(c);
                        send_seq = 0;
                        break;
                    }
                }
            }
            let Some(cipher) = &send_cipher else {
                shared.closed.store(true, Ordering::SeqCst);
                return;
            };
            let seq = send_seq;
            send_seq = send_seq.wrapping_add(1);
            let aad = build_frame_aad(frame.msg_type.code(), seq);
            let Ok(ct) = cipher.encrypt(seq, &aad, &frame.payload) else {
                shared.closed.store(true, Ordering::SeqCst);
                return;
            };
            encode_wire_frame(frame.msg_type, &ct)
        } else {
            encode_wire_frame(frame.msg_type, &frame.payload)
        };

        let is_media = frame.priority != PacketPriority::Bulk;
        if is_media {
            shared
                .in_flight_write_bytes
                .fetch_add(wire_bytes.len(), Ordering::Relaxed);
        }
        let res = write_half.write_all(&wire_bytes).await;
        if is_media {
            shared
                .in_flight_write_bytes
                .fetch_sub(wire_bytes.len(), Ordering::Relaxed);
        }
        if res.is_err() {
            shared.closed.store(true, Ordering::SeqCst);
            return;
        }
        shared
            .bytes_sent
            .fetch_add(wire_bytes.len() as u64, Ordering::Relaxed);
    }
}

async fn run_udp_writer_loop(
    udp_writer: ReliableUdpWriter,
    shared: Arc<SharedWriterState>,
    mut control_rx: mpsc::UnboundedReceiver<WriterControl>,
) {
    let mut send_cipher: Option<Aes256GcmCipher> = None;
    let mut send_seq: u64 = 0;

    loop {
        while let Ok(cmd) = control_rx.try_recv() {
            match cmd {
                WriterControl::EnableEncryption(c) => {
                    send_cipher = Some(c);
                    send_seq = 0;
                }
                WriterControl::SetTcpSendBufferSize(_) => {}
                WriterControl::Shutdown => {
                    udp_writer.close();
                    shared.closed.store(true, Ordering::SeqCst);
                    return;
                }
            }
        }

        let next = shared.queue.lock().pop_next();
        let Some(frame) = next else {
            if shared.closed.load(Ordering::Relaxed) || udp_writer.is_closed() {
                shared.closed.store(true, Ordering::SeqCst);
                return;
            }
            shared.notify.notified().await;
            continue;
        };

        let wire_bytes = if frame.encrypt {
            if send_cipher.is_none() {
                while let Ok(cmd) = control_rx.try_recv() {
                    if let WriterControl::EnableEncryption(c) = cmd {
                        send_cipher = Some(c);
                        send_seq = 0;
                        break;
                    }
                }
            }
            let Some(cipher) = &send_cipher else {
                shared.closed.store(true, Ordering::SeqCst);
                return;
            };
            let seq = send_seq;
            send_seq = send_seq.wrapping_add(1);
            let aad = build_frame_aad(frame.msg_type.code(), seq);
            let Ok(ct) = cipher.encrypt(seq, &aad, &frame.payload) else {
                shared.closed.store(true, Ordering::SeqCst);
                return;
            };
            encode_wire_frame(frame.msg_type, &ct)
        } else {
            encode_wire_frame(frame.msg_type, &frame.payload)
        };

        if udp_writer.send_bytes(&wire_bytes).is_err() {
            shared.closed.store(true, Ordering::SeqCst);
            return;
        }
        shared
            .bytes_sent
            .fetch_add(wire_bytes.len() as u64, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyan_crypto::derive_session_keys;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_secure_connection_handshake_then_encrypted_priority_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_fut = TcpStream::connect(addr);
        let server_fut = listener.accept();
        let (client_res, server_res) = tokio::join!(client_fut, server_fut);
        let (server_stream, _) = server_res.unwrap();

        let (mut c_rx, c_tx) = SecureConnection::from_tcp(client_res.unwrap()).unwrap();
        let (mut s_rx, s_tx) = SecureConnection::from_tcp(server_stream).unwrap();

        // Plaintext handshake
        s_tx.send_plaintext_frame(MsgType::ServerHello, b"hello-srv".to_vec())
            .unwrap();
        let f = c_rx.recv_frame().await.unwrap();
        assert_eq!(f.msg_type, MsgType::ServerHello);
        assert_eq!(f.payload, b"hello-srv");

        let keys = derive_session_keys(&[7u8; 32], &[1u8; 32], &[2u8; 32]).unwrap();
        c_tx.send_plaintext_frame(MsgType::ClientHello, b"hello-cli".to_vec())
            .unwrap();
        let f2 = s_rx.recv_frame().await.unwrap();
        assert_eq!(f2.msg_type, MsgType::ClientHello);

        // Enable AES-256-GCM on both peers
        let c_enc = Aes256GcmCipher::new(&keys.c2s_key, &keys.c2s_salt).unwrap();
        let c_dec = Aes256GcmCipher::new(&keys.s2c_key, &keys.s2c_salt).unwrap();
        let s_enc = Aes256GcmCipher::new(&keys.s2c_key, &keys.s2c_salt).unwrap();
        let s_dec = Aes256GcmCipher::new(&keys.c2s_key, &keys.c2s_salt).unwrap();

        c_rx.enable_decryption(c_dec);
        c_tx.enable_encryption(c_enc).unwrap();
        s_rx.enable_decryption(s_dec);
        s_tx.enable_encryption(s_enc).unwrap();

        s_tx.send_frame(MsgType::AuthResult, b"accepted".to_vec())
            .unwrap();
        let auth = c_rx.recv_frame().await.unwrap();
        assert_eq!(auth.msg_type, MsgType::AuthResult);
        assert_eq!(auth.payload, b"accepted");

        c_tx.send_frame(MsgType::Ping, b"ping-1".to_vec()).unwrap();
        let ping = s_rx.recv_frame().await.unwrap();
        assert_eq!(ping.msg_type, MsgType::Ping);
        assert_eq!(ping.payload, b"ping-1");

        c_tx.close();
        s_tx.close();
    }
}
