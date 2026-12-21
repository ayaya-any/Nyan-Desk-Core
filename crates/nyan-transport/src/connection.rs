//! Async encrypted framed connection (`SecureConnection`) running over TCP or `ReliableUdpChannel`,
//! with authenticated make-before-break Relay -> P2P hot-upgrade support.
//!
//! Architecture:
//! - Writer side owns an `Arc<Mutex<PriorityFrameQueue>>` + unified background async flush task so
//!   `send_frame()` is non-blocking, supports `MouseAction::Move` coalescing & keyframe preemption,
//!   encrypts frames **at flush time**, and can atomically hot-swap between TCP and `ReliableUdpChannel`
//!   without dropping queued frames or breaking AES-GCM monotonic sequence numbers.
//! - Reader side (`SecureReader`) runs directly on the caller's async task (`recv_frame().await`)
//!   and uses make-before-break dual-read overlap during hot-upgrades so in-flight frames on the
//!   previous Relay transport finish draining cleanly alongside the newly upgraded P2P transport.
//! - Dynamic TCP `SO_SNDBUF` sizing (`set_tcp_send_buffer_size`) prevents kernel send buffer bloat
//!   on low-bandwidth connections.

use crate::abr::TransportTelemetry;
use crate::fec::{
    build_media_shard_aad, fec_encode_frame, pack_media_header_meta, recommended_fec_parity,
    MediaDatagramReassembler, MAX_DATA_SHARDS, MAX_MEDIA_SHARD_BYTES, MEDIA_DATAGRAM_META_SIZE,
    MEDIA_NONCE_HIGH_BIT,
};
use crate::qos::{encode_wire_frame, FrameDecoder, FramingError, PriorityFrameQueue};
use crate::reliable_udp::{
    ReliableUdpChannel, ReliableUdpReader, ReliableUdpWriter, UdpIncomingEvent,
};
use nyan_crypto::{
    build_frame_aad, compute_path_upgrade_proof, derive_path_upgrade_keys, Aes256GcmCipher,
    CryptoError, SessionKeys,
};
use nyan_wire::{
    serialized_video_frame_is_key, MsgType, PacketPriority, PATH_UPGRADE_HANDSHAKE_LEN,
    PATH_UPGRADE_MAGIC,
};
use parking_lot::{Mutex, RwLock};
use socket2::SockRef;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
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
    #[error("path upgrade handshake failed: {0}")]
    UpgradeFailed(String),
    #[error("connection closed")]
    Closed,
}

#[derive(Debug, Clone)]
pub struct IncomingFrame {
    pub msg_type: MsgType,
    pub payload: Vec<u8>,
}

/// Builds the 41-byte authenticated `"NYUP"` path-upgrade handshake packet:
/// `[4B "NYUP"][4B epoch_u32_BE][1B role: 0=Host, 1=Client][32B HMAC-SHA256]`
pub fn build_path_upgrade_packet(
    auth_key: &[u8; 32],
    epoch: u32,
    is_host: bool,
    session_token: &str,
) -> [u8; PATH_UPGRADE_HANDSHAKE_LEN] {
    let role_tag = if is_host { 0u8 } else { 1u8 };
    let proof = compute_path_upgrade_proof(auth_key, epoch, role_tag, session_token);
    let mut pkt = [0u8; PATH_UPGRADE_HANDSHAKE_LEN];
    pkt[0..4].copy_from_slice(&PATH_UPGRADE_MAGIC);
    pkt[4..8].copy_from_slice(&epoch.to_be_bytes());
    pkt[8] = role_tag;
    pkt[9..41].copy_from_slice(&proof);
    pkt
}

/// Verifies a peer's 41-byte `"NYUP"` path-upgrade handshake packet in constant time.
pub fn verify_path_upgrade_packet(
    pkt: &[u8],
    auth_key: &[u8; 32],
    expected_epoch: u32,
    expect_peer_is_host: bool,
    session_token: &str,
) -> bool {
    if pkt.len() < PATH_UPGRADE_HANDSHAKE_LEN || pkt[0..4] != PATH_UPGRADE_MAGIC {
        return false;
    }
    let epoch = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if epoch != expected_epoch {
        return false;
    }
    let expected_role = if expect_peer_is_host { 0u8 } else { 1u8 };
    if pkt[8] != expected_role {
        return false;
    }
    let expected_proof = compute_path_upgrade_proof(auth_key, epoch, expected_role, session_token);
    let mut diff = 0u8;
    for (&a, &b) in pkt[9..41].iter().zip(expected_proof.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

/// Executes the mutual `"NYUP"` HMAC-SHA256 authentication handshake on a freshly punched
/// `ReliableUdpChannel` and derives fresh epoch AES-256-GCM keys.
/// Returns `(udp_reader, udp_writer, leftover_bytes, epoch_keys)`.
pub async fn perform_path_upgrade_handshake_udp(
    channel: ReliableUdpChannel,
    auth_key: &[u8; 32],
    epoch: u32,
    is_host: bool,
    session_token: &str,
    timeout: Duration,
) -> Result<(ReliableUdpReader, ReliableUdpWriter, Vec<u8>, SessionKeys), ConnectionError> {
    let (mut reader, writer) = channel.split();
    let my_pkt = build_path_upgrade_packet(auth_key, epoch, is_host, session_token);
    writer
        .send_bytes(&my_pkt)
        .map_err(|e| ConnectionError::UpgradeFailed(format!("udp send failed: {e}")))?;

    let mut acc = Vec::with_capacity(PATH_UPGRADE_HANDSHAKE_LEN);
    let deadline = tokio::time::Instant::now() + timeout;
    while acc.len() < PATH_UPGRADE_HANDSHAKE_LEN {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            writer.close();
            return Err(ConnectionError::UpgradeFailed(
                "UDP NYUP handshake timed out".to_string(),
            ));
        }
        match tokio::time::timeout(rem, reader.recv_chunk()).await {
            Ok(Some(chunk)) => acc.extend_from_slice(&chunk),
            Ok(None) => {
                writer.close();
                return Err(ConnectionError::UpgradeFailed(
                    "UDP channel closed during NYUP handshake".to_string(),
                ));
            }
            Err(_) => {
                writer.close();
                return Err(ConnectionError::UpgradeFailed(
                    "UDP NYUP handshake timed out".to_string(),
                ));
            }
        }
    }

    if !verify_path_upgrade_packet(
        &acc[..PATH_UPGRADE_HANDSHAKE_LEN],
        auth_key,
        epoch,
        !is_host,
        session_token,
    ) {
        writer.close();
        return Err(ConnectionError::UpgradeFailed(
            "UDP NYUP HMAC authentication failed".to_string(),
        ));
    }

    let leftover = acc.split_off(PATH_UPGRADE_HANDSHAKE_LEN);
    let keys = derive_path_upgrade_keys(auth_key, epoch, session_token)?;
    Ok((reader, writer, leftover, keys))
}

/// Executes the mutual `"NYUP"` HMAC-SHA256 authentication handshake on a freshly punched
/// P2P `TcpStream` and derives fresh epoch AES-256-GCM keys.
pub async fn perform_path_upgrade_handshake_tcp(
    mut stream: TcpStream,
    auth_key: &[u8; 32],
    epoch: u32,
    is_host: bool,
    session_token: &str,
    timeout: Duration,
) -> Result<(TcpStream, SessionKeys), ConnectionError> {
    let _ = stream.set_nodelay(true);
    {
        let sock_ref = SockRef::from(&stream);
        let _ = sock_ref.set_keepalive(true);
        let _ = sock_ref.set_send_buffer_size(64 * 1024);
        let _ = sock_ref.set_recv_buffer_size(1024 * 1024);
    }

    let my_pkt = build_path_upgrade_packet(auth_key, epoch, is_host, session_token);
    let mut peer_pkt = [0u8; PATH_UPGRADE_HANDSHAKE_LEN];

    tokio::time::timeout(timeout, async {
        stream.write_all(&my_pkt).await?;
        stream.flush().await?;
        stream.read_exact(&mut peer_pkt).await?;
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(|_| ConnectionError::UpgradeFailed("TCP NYUP handshake timed out".to_string()))??;

    if !verify_path_upgrade_packet(&peer_pkt, auth_key, epoch, !is_host, session_token) {
        return Err(ConnectionError::UpgradeFailed(
            "TCP NYUP HMAC authentication failed".to_string(),
        ));
    }

    let keys = derive_path_upgrade_keys(auth_key, epoch, session_token)?;
    Ok((stream, keys))
}

enum WriterTransport {
    Tcp(OwnedWriteHalf),
    Udp(ReliableUdpWriter),
}

enum WriterControl {
    EnableEncryption(Aes256GcmCipher),
    SetTcpSendBufferSize(usize),
    HotSwapTransport {
        transport: WriterTransport,
        send_cipher: Aes256GcmCipher,
    },
    Shutdown,
}

struct SharedWriterState {
    queue: Mutex<PriorityFrameQueue>,
    notify: Notify,
    encryption_enabled: AtomicBool,
    udp_media_datagrams_enabled: AtomicBool,
    is_udp: AtomicBool,
    udp_writer: RwLock<Option<ReliableUdpWriter>>,
    peer_addr: RwLock<SocketAddr>,
    closed: AtomicBool,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    in_flight_write_bytes: AtomicUsize,
    fec_recovered_rx: AtomicU64,
}

/// Cloneable async writer handle for sending prioritized frames and inspecting backlog/stats.
/// All clones automatically observe hot-swapped P2P transports and telemetry.
#[derive(Clone)]
pub struct SecureWriter {
    shared: Arc<SharedWriterState>,
    control_tx: mpsc::UnboundedSender<WriterControl>,
}

impl SecureWriter {
    pub fn peer_addr(&self) -> SocketAddr {
        *self.shared.peer_addr.read()
    }

    pub fn is_udp(&self) -> bool {
        self.shared.is_udp.load(Ordering::Acquire)
    }

    /// Enables Stage 4 zero-HoL encrypted UDP media datagrams + adaptive GF(256) RS-FEC
    /// for `VideoFrame` and `AudioFrame` on P2P UDP connections once both peers negotiate support.
    pub fn enable_udp_media_datagrams(&self, enabled: bool) {
        if self.is_udp() {
            self.shared
                .udp_media_datagrams_enabled
                .store(enabled, Ordering::Release);
        }
    }

    pub fn udp_media_datagrams_enabled(&self) -> bool {
        self.is_udp()
            && self
                .shared
                .udp_media_datagrams_enabled
                .load(Ordering::Acquire)
    }

    pub fn fec_recovered_rx_frames(&self) -> u64 {
        self.shared.fec_recovered_rx.load(Ordering::Relaxed)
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

    /// Atomically hot-swaps the outbound writer transport to an authenticated P2P `ReliableUdpWriter`
    /// with a fresh epoch AES-256-GCM cipher. All queued frames in `PriorityFrameQueue` seamlessly
    /// flush over the new P2P UDP channel with `send_seq = 0`.
    pub fn hot_swap_to_udp(
        &self,
        udp_writer: ReliableUdpWriter,
        send_cipher: Aes256GcmCipher,
    ) -> Result<(), ConnectionError> {
        if self.is_closed() {
            return Err(ConnectionError::Closed);
        }
        let new_peer = udp_writer.peer_addr();
        *self.shared.peer_addr.write() = new_peer;
        *self.shared.udp_writer.write() = Some(udp_writer.clone());
        self.shared.is_udp.store(true, Ordering::Release);
        self.shared
            .encryption_enabled
            .store(true, Ordering::Release);
        self.control_tx
            .send(WriterControl::HotSwapTransport {
                transport: WriterTransport::Udp(udp_writer),
                send_cipher,
            })
            .map_err(|_| ConnectionError::Closed)?;
        self.shared.notify.notify_one();
        Ok(())
    }

    /// Atomically hot-swaps the outbound writer transport to an authenticated P2P TCP write half
    /// with a fresh epoch AES-256-GCM cipher.
    pub fn hot_swap_to_tcp(
        &self,
        write_half: OwnedWriteHalf,
        peer_addr: SocketAddr,
        send_cipher: Aes256GcmCipher,
    ) -> Result<(), ConnectionError> {
        if self.is_closed() {
            return Err(ConnectionError::Closed);
        }
        *self.shared.peer_addr.write() = peer_addr;
        *self.shared.udp_writer.write() = None;
        self.shared.is_udp.store(false, Ordering::Release);
        self.shared
            .udp_media_datagrams_enabled
            .store(false, Ordering::Release);
        self.shared
            .encryption_enabled
            .store(true, Ordering::Release);
        self.control_tx
            .send(WriterControl::HotSwapTransport {
                transport: WriterTransport::Tcp(write_half),
                send_cipher,
            })
            .map_err(|_| ConnectionError::Closed)?;
        self.shared.notify.notify_one();
        Ok(())
    }

    /// Dynamically adjusts TCP `SO_SNDBUF` to prevent kernel send buffer bloat on narrow links.
    pub fn set_tcp_send_buffer_size(&self, bytes: usize) {
        if !self.is_udp() && !self.is_closed() {
            let _ = self
                .control_tx
                .send(WriterControl::SetTcpSendBufferSize(bytes));
            self.shared.notify.notify_one();
        }
    }

    /// Media & control queued bytes (`Critical + Audio + Video` + UDP media queue), excluding `Bulk`.
    pub fn media_backlog_bytes(&self) -> usize {
        let q_media = self.shared.queue.lock().media_backlog_bytes();
        let udp_media_pending = self
            .shared
            .udp_writer
            .read()
            .as_ref()
            .map(|u| u.media_pending_bytes())
            .unwrap_or(0);
        let in_flight = self.shared.in_flight_write_bytes.load(Ordering::Relaxed);
        q_media
            .saturating_add(udp_media_pending)
            .saturating_add(in_flight)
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
        self.shared
            .udp_writer
            .read()
            .as_ref()
            .map(|u| u.telemetry())
    }

    /// Graceful close that allows any already-queued `Critical` frames (such as `MsgType::Disconnect`)
    /// to flush through the writer task before tearing down the underlying socket.
    pub fn close_graceful(&self) {
        let _ = self.control_tx.send(WriterControl::Shutdown);
        self.shared.notify.notify_waiters();
    }

    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        let _ = self.control_tx.send(WriterControl::Shutdown);
        self.shared.notify.notify_waiters();
        if let Some(u) = self.shared.udp_writer.read().as_ref() {
            u.close();
        }
    }
}

enum ReaderTransport {
    Tcp(OwnedReadHalf),
    Udp(ReliableUdpReader),
}

struct DrainingReader {
    transport: ReaderTransport,
    decoder: FrameDecoder,
    recv_cipher: Option<Aes256GcmCipher>,
    recv_seq: u64,
    read_buf: Vec<u8>,
    deadline: tokio::time::Instant,
}

impl DrainingReader {
    fn pop_decoded_frame(&mut self) -> Result<Option<IncomingFrame>, ConnectionError> {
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
                return Ok(Some(IncomingFrame { msg_type, payload }));
            }
        }
        Ok(None)
    }

    async fn read_into_decoder(&mut self, shared: &SharedWriterState) -> bool {
        match &mut self.transport {
            ReaderTransport::Tcp(tcp_rx) => match tcp_rx.read(&mut self.read_buf).await {
                Ok(0) | Err(_) => false,
                Ok(n) => {
                    shared.bytes_received.fetch_add(n as u64, Ordering::Relaxed);
                    self.decoder.push(&self.read_buf[..n]);
                    true
                }
            },
            ReaderTransport::Udp(udp_rx) => match udp_rx.recv_chunk().await {
                Some(chunk) => {
                    shared
                        .bytes_received
                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    self.decoder.push(&chunk);
                    true
                }
                None => false,
            },
        }
    }
}

/// Async reader half owned by the session loop (eliminates handshake encryption races and supports
/// make-before-break dual-read draining during Relay -> P2P hot-upgrades).
pub struct SecureReader {
    transport: ReaderTransport,
    decoder: FrameDecoder,
    recv_cipher: Option<Aes256GcmCipher>,
    recv_seq: u64,
    read_buf: Vec<u8>,
    shared: Arc<SharedWriterState>,
    udp_ack_writer: Option<ReliableUdpWriter>,
    media_reassembler: MediaDatagramReassembler,
    last_media_ack: Instant,
    media_rx_since_ack: u32,
    draining_old: Option<DrainingReader>,
}

impl SecureReader {
    /// Installs AES-256-GCM decryption for all subsequent frames returned by `recv_frame`.
    pub fn enable_decryption(&mut self, cipher: Aes256GcmCipher) {
        self.recv_cipher = Some(cipher);
        self.recv_seq = 0;
    }

    /// Hot-swaps the reader to a newly authenticated P2P `ReliableUdpReader` while keeping the
    /// previous transport open in a 500 ms make-before-break drain window so in-flight Relay
    /// frames finish delivering with zero loss.
    pub fn hot_swap_to_udp(
        &mut self,
        udp_reader: ReliableUdpReader,
        udp_writer: ReliableUdpWriter,
        recv_cipher: Aes256GcmCipher,
        initial_bytes: Vec<u8>,
    ) {
        let old_transport = std::mem::replace(&mut self.transport, ReaderTransport::Udp(udp_reader));
        let mut new_decoder = FrameDecoder::new();
        if !initial_bytes.is_empty() {
            new_decoder.push(&initial_bytes);
        }
        let old_decoder = std::mem::replace(&mut self.decoder, new_decoder);
        let old_cipher = self.recv_cipher.replace(recv_cipher);
        let old_seq = std::mem::replace(&mut self.recv_seq, 0);
        let old_read_buf = std::mem::take(&mut self.read_buf);

        self.udp_ack_writer = Some(udp_writer);
        self.media_reassembler = MediaDatagramReassembler::new();
        self.last_media_ack = Instant::now();
        self.media_rx_since_ack = 0;

        self.draining_old = Some(DrainingReader {
            transport: old_transport,
            decoder: old_decoder,
            recv_cipher: old_cipher,
            recv_seq: old_seq,
            read_buf: if old_read_buf.is_empty() {
                vec![0u8; 64 * 1024]
            } else {
                old_read_buf
            },
            deadline: tokio::time::Instant::now() + Duration::from_millis(500),
        });
    }

    /// Hot-swaps the reader to a newly authenticated P2P TCP `OwnedReadHalf` with a 500 ms
    /// make-before-break drain window for in-flight Relay frames.
    pub fn hot_swap_to_tcp(&mut self, read_half: OwnedReadHalf, recv_cipher: Aes256GcmCipher) {
        let old_transport = std::mem::replace(&mut self.transport, ReaderTransport::Tcp(read_half));
        let old_decoder = std::mem::replace(&mut self.decoder, FrameDecoder::new());
        let old_cipher = self.recv_cipher.replace(recv_cipher);
        let old_seq = std::mem::replace(&mut self.recv_seq, 0);
        let old_read_buf = std::mem::replace(&mut self.read_buf, vec![0u8; 64 * 1024]);

        self.udp_ack_writer = None;
        self.media_reassembler = MediaDatagramReassembler::new();
        self.last_media_ack = Instant::now();
        self.media_rx_since_ack = 0;

        self.draining_old = Some(DrainingReader {
            transport: old_transport,
            decoder: old_decoder,
            recv_cipher: old_cipher,
            recv_seq: old_seq,
            read_buf: if old_read_buf.is_empty() {
                vec![0u8; 64 * 1024]
            } else {
                old_read_buf
            },
            deadline: tokio::time::Instant::now() + Duration::from_millis(500),
        });
    }

    fn pop_primary_frame(&mut self) -> Result<Option<IncomingFrame>, ConnectionError> {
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
                return Ok(Some(IncomingFrame { msg_type, payload }));
            }
            tracing::debug!(
                code = raw.msg_type_code,
                "skipping unknown NyanWire message type"
            );
        }
        Ok(None)
    }

    fn handle_udp_event(&mut self, event: UdpIncomingEvent) -> Option<IncomingFrame> {
        match event {
            UdpIncomingEvent::MediaDatagram(md) => {
                self.shared
                    .bytes_received
                    .fetch_add((md.payload.len() + 18) as u64, Ordering::Relaxed);
                if let Some(cipher) = &self.recv_cipher {
                    self.media_rx_since_ack = self.media_rx_since_ack.saturating_add(1);
                    let completed = self.media_reassembler.ingest_shard(
                        cipher,
                        md.media_pkt_seq,
                        md.media_frame_id,
                        md.header_meta,
                        &md.payload,
                    );
                    if self.media_rx_since_ack >= 12
                        || self.last_media_ack.elapsed() >= Duration::from_millis(120)
                    {
                        if let (Some(ack_w), Some(stats)) = (
                            &self.udp_ack_writer,
                            self.media_reassembler.take_ack_stats(),
                        ) {
                            let _ = ack_w.send_media_ack(
                                stats.highest_completed_frame_id,
                                stats.received_datagrams_delta,
                                stats.lost_datagrams_delta,
                                stats.fec_recovered_frames_delta,
                            );
                            self.last_media_ack = Instant::now();
                            self.media_rx_since_ack = 0;
                        }
                    }
                    if let Some(done) = completed {
                        if done.fec_recovered {
                            self.shared.fec_recovered_rx.fetch_add(1, Ordering::Relaxed);
                        }
                        return Some(IncomingFrame {
                            msg_type: done.msg_type,
                            payload: done.payload,
                        });
                    }
                }
                None
            }
            UdpIncomingEvent::StreamChunk(chunk) => {
                self.shared
                    .bytes_received
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                self.decoder.push(&chunk);
                None
            }
        }
    }

    /// Receives and decodes (and decrypts, once enabled) the next protocol frame.
    /// During hot-upgrade make-before-break overlap, concurrently drains in-flight frames from the
    /// old transport alongside the new P2P transport without dropping frames or disconnecting when
    /// the old Relay closes.
    pub async fn recv_frame(&mut self) -> Result<IncomingFrame, ConnectionError> {
        loop {
            // 1. Drain any already-buffered complete frame from the old transport first (FIFO).
            if let Some(old) = self.draining_old.as_mut() {
                match old.pop_decoded_frame() {
                    Ok(Some(frame)) => return Ok(frame),
                    Ok(None) => {}
                    Err(_) => {
                        self.draining_old = None;
                    }
                }
            }

            // 2. Drain any already-buffered complete frame from the primary transport.
            if let Some(frame) = self.pop_primary_frame()? {
                return Ok(frame);
            }

            // 3. If make-before-break overlap is active, select across both old and new transports.
            if self.draining_old.is_some() {
                let old_deadline = self.draining_old.as_ref().unwrap().deadline;
                if tokio::time::Instant::now() >= old_deadline {
                    self.draining_old = None;
                    continue;
                }

                let shared = Arc::clone(&self.shared);
                let old_ref = self.draining_old.as_mut().unwrap();
                enum DualEvent {
                    OldAlive(bool),
                    OldTimeout,
                    NewTcp(io::Result<usize>),
                    NewUdp(Option<UdpIncomingEvent>),
                }

                let ev = match &mut self.transport {
                    ReaderTransport::Tcp(tcp_rx) => {
                        let read_buf = &mut self.read_buf;
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(old_deadline) => DualEvent::OldTimeout,
                            alive = old_ref.read_into_decoder(&shared) => DualEvent::OldAlive(alive),
                            res = tcp_rx.read(read_buf) => DualEvent::NewTcp(res),
                        }
                    }
                    ReaderTransport::Udp(udp_rx) => {
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(old_deadline) => DualEvent::OldTimeout,
                            alive = old_ref.read_into_decoder(&shared) => DualEvent::OldAlive(alive),
                            ev = udp_rx.recv_any() => DualEvent::NewUdp(ev),
                        }
                    }
                };

                match ev {
                    DualEvent::OldTimeout | DualEvent::OldAlive(false) => {
                        self.draining_old = None;
                    }
                    DualEvent::OldAlive(true) => {}
                    DualEvent::NewTcp(Ok(0)) => {
                        self.shared.closed.store(true, Ordering::SeqCst);
                        return Err(ConnectionError::Closed);
                    }
                    DualEvent::NewTcp(Ok(n)) => {
                        self.shared
                            .bytes_received
                            .fetch_add(n as u64, Ordering::Relaxed);
                        self.decoder.push(&self.read_buf[..n]);
                        // Tighten drain window once new P2P data is flowing cleanly.
                        if let Some(old) = self.draining_old.as_mut() {
                            let soon = tokio::time::Instant::now() + Duration::from_millis(180);
                            if old.deadline > soon {
                                old.deadline = soon;
                            }
                        }
                    }
                    DualEvent::NewTcp(Err(e)) => return Err(ConnectionError::Io(e)),
                    DualEvent::NewUdp(None) => {
                        self.shared.closed.store(true, Ordering::SeqCst);
                        return Err(ConnectionError::Closed);
                    }
                    DualEvent::NewUdp(Some(udp_ev)) => {
                        if let Some(old) = self.draining_old.as_mut() {
                            let soon = tokio::time::Instant::now() + Duration::from_millis(180);
                            if old.deadline > soon {
                                old.deadline = soon;
                            }
                        }
                        if let Some(frame) = self.handle_udp_event(udp_ev) {
                            return Ok(frame);
                        }
                    }
                }
                continue;
            }

            // 4. Normal steady-state single-transport read.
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
                    let Some(event) = udp_rx.recv_any().await else {
                        self.shared.closed.store(true, Ordering::SeqCst);
                        return Err(ConnectionError::Closed);
                    };
                    if let Some(frame) = self.handle_udp_event(event) {
                        return Ok(frame);
                    }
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
            let _ = sock_ref.set_recv_buffer_size(1024 * 1024);
        }
        let peer_addr = stream.peer_addr()?;
        let (read_half, write_half) = stream.into_split();

        let shared = Arc::new(SharedWriterState {
            queue: Mutex::new(PriorityFrameQueue::new()),
            notify: Notify::new(),
            encryption_enabled: AtomicBool::new(false),
            udp_media_datagrams_enabled: AtomicBool::new(false),
            is_udp: AtomicBool::new(false),
            udp_writer: RwLock::new(None),
            peer_addr: RwLock::new(peer_addr),
            closed: AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            in_flight_write_bytes: AtomicUsize::new(0),
            fec_recovered_rx: AtomicU64::new(0),
        });
        let (control_tx, control_rx) = mpsc::unbounded_channel();

        let task_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            run_unified_writer_loop(WriterTransport::Tcp(write_half), task_shared, control_rx)
                .await;
        });

        let reader = SecureReader {
            transport: ReaderTransport::Tcp(read_half),
            decoder: FrameDecoder::new(),
            recv_cipher: None,
            recv_seq: 0,
            read_buf: vec![0u8; 64 * 1024],
            shared: Arc::clone(&shared),
            udp_ack_writer: None,
            media_reassembler: MediaDatagramReassembler::new(),
            last_media_ack: Instant::now(),
            media_rx_since_ack: 0,
            draining_old: None,
        };
        let writer = SecureWriter { shared, control_tx };
        Ok((reader, writer))
    }

    pub fn from_udp(channel: ReliableUdpChannel) -> (SecureReader, SecureWriter) {
        let peer_addr = channel.peer_addr();
        let (udp_reader, udp_writer) = channel.split();

        let shared = Arc::new(SharedWriterState {
            queue: Mutex::new(PriorityFrameQueue::new()),
            notify: Notify::new(),
            encryption_enabled: AtomicBool::new(false),
            udp_media_datagrams_enabled: AtomicBool::new(false),
            is_udp: AtomicBool::new(true),
            udp_writer: RwLock::new(Some(udp_writer.clone())),
            peer_addr: RwLock::new(peer_addr),
            closed: AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            in_flight_write_bytes: AtomicUsize::new(0),
            fec_recovered_rx: AtomicU64::new(0),
        });
        let (control_tx, control_rx) = mpsc::unbounded_channel();

        let task_shared = Arc::clone(&shared);
        let task_udp = udp_writer.clone();
        tokio::spawn(async move {
            run_unified_writer_loop(WriterTransport::Udp(task_udp), task_shared, control_rx).await;
        });

        let reader = SecureReader {
            transport: ReaderTransport::Udp(udp_reader),
            decoder: FrameDecoder::new(),
            recv_cipher: None,
            recv_seq: 0,
            read_buf: Vec::new(),
            shared: Arc::clone(&shared),
            udp_ack_writer: Some(udp_writer),
            media_reassembler: MediaDatagramReassembler::new(),
            last_media_ack: Instant::now(),
            media_rx_since_ack: 0,
            draining_old: None,
        };
        let writer = SecureWriter { shared, control_tx };
        (reader, writer)
    }
}

fn retire_old_writer_transport(old: WriterTransport) {
    tokio::spawn(async move {
        // Make-Before-Break grace window (1500 ms, comfortably longer than initial 180 ms UDP RTO)
        // so the slower peer completes NYUP + hot-swap before receiving FIN on the old Relay socket.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        match old {
            WriterTransport::Tcp(mut wh) => {
                let _ = wh.shutdown().await;
            }
            WriterTransport::Udp(uw) => {
                uw.close();
            }
        }
    });
}

async fn run_unified_writer_loop(
    mut transport: WriterTransport,
    shared: Arc<SharedWriterState>,
    mut control_rx: mpsc::UnboundedReceiver<WriterControl>,
) {
    let mut send_cipher: Option<Aes256GcmCipher> = None;
    let mut send_seq: u64 = 0;
    let mut last_sndbuf: usize = 64 * 1024;
    let mut last_media_tx: Option<Instant> = None;
    let mut last_bulk_tx: Option<Instant> = None;
    let mut media_frame_seq: u32 = 1;
    let mut media_pkt_seq: u32 = 1;

    loop {
        while let Ok(cmd) = control_rx.try_recv() {
            match cmd {
                WriterControl::EnableEncryption(c) => {
                    send_cipher = Some(c);
                    send_seq = 0;
                }
                WriterControl::SetTcpSendBufferSize(sz) => {
                    if let WriterTransport::Tcp(ref write_half) = transport {
                        let clamped = sz.clamp(32 * 1024, 1024 * 1024);
                        if clamped.abs_diff(last_sndbuf) >= 16 * 1024 {
                            let sock_ref = SockRef::from(write_half.as_ref());
                            if sock_ref.set_send_buffer_size(clamped).is_ok() {
                                last_sndbuf = clamped;
                            }
                        }
                    }
                }
                WriterControl::HotSwapTransport {
                    transport: new_transport,
                    send_cipher: new_cipher,
                } => {
                    let old = std::mem::replace(&mut transport, new_transport);
                    retire_old_writer_transport(old);
                    send_cipher = Some(new_cipher);
                    send_seq = 0;
                    media_frame_seq = 1;
                    media_pkt_seq = 1;
                    last_sndbuf = 64 * 1024;
                }
                WriterControl::Shutdown => {
                    // Best-effort flush of any queued Critical frames (e.g. MsgType::Disconnect)
                    // before tearing down the transport so the peer sees the disconnect reason.
                    let mut flushed_critical = 0usize;
                    while flushed_critical < 4 {
                        let next_crit = {
                            let mut q = shared.queue.lock();
                            q.pop_next_with_bulk_gate(false)
                                .filter(|f| f.priority == PacketPriority::Critical)
                        };
                        let Some(frame) = next_crit else { break };
                        flushed_critical += 1;
                        let wire_opt = if frame.encrypt {
                            send_cipher.as_ref().and_then(|cipher| {
                                let seq = send_seq;
                                send_seq = send_seq.wrapping_add(1);
                                let aad = build_frame_aad(frame.msg_type.code(), seq);
                                cipher
                                    .encrypt(seq, &aad, &frame.payload)
                                    .ok()
                                    .map(|ct| encode_wire_frame(frame.msg_type, &ct))
                            })
                        } else {
                            Some(encode_wire_frame(frame.msg_type, &frame.payload))
                        };
                        if let Some(wire_bytes) = wire_opt {
                            match &mut transport {
                                WriterTransport::Tcp(wh) => {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(120),
                                        wh.write_all(&wire_bytes),
                                    )
                                    .await;
                                }
                                WriterTransport::Udp(uw) => {
                                    let _ = uw.send_bytes(&wire_bytes);
                                }
                            }
                        }
                    }
                    match &mut transport {
                        WriterTransport::Tcp(wh) => {
                            let _ = wh.shutdown().await;
                        }
                        WriterTransport::Udp(uw) => {
                            if flushed_critical > 0 {
                                tokio::time::sleep(Duration::from_millis(35)).await;
                            }
                            uw.close();
                        }
                    }
                    shared.closed.store(true, Ordering::SeqCst);
                    return;
                }
            }
        }

        let is_tcp = matches!(transport, WriterTransport::Tcp(_));
        let narrow_media_active = is_tcp
            && last_sndbuf <= 64 * 1024
            && last_media_tx.is_some_and(|t| t.elapsed() < Duration::from_millis(250));
        let bulk_pacing_interval = Duration::from_millis(200);
        let bulk_wait = if is_tcp {
            if narrow_media_active {
                last_bulk_tx.and_then(|t| bulk_pacing_interval.checked_sub(t.elapsed()))
            } else {
                None
            }
        } else if let WriterTransport::Udp(ref uw) = transport {
            // Apply Bulk backpressure on P2P UDP so FileTransferManager's 128 KB queue cap
            // engages cleanly instead of dumping unbounded file chunks into ReliableUdpChannel.
            if uw.reliable_pending_bytes() >= 96 * 1024 {
                Some(Duration::from_millis(15))
            } else {
                None
            }
        } else {
            None
        };
        let allow_bulk = bulk_wait.is_none();

        let (next, has_deferred_bulk) = {
            let mut q = shared.queue.lock();
            let frame = q.pop_next_with_bulk_gate(allow_bulk);
            let deferred = frame.is_none() && !allow_bulk && q.bulk_queued_bytes() > 0;
            (frame, deferred)
        };

        let Some(frame) = next else {
            let udp_closed = matches!(&transport, WriterTransport::Udp(uw) if uw.is_closed());
            if shared.closed.load(Ordering::Relaxed) || udp_closed {
                if let WriterTransport::Tcp(ref mut wh) = transport {
                    let _ = wh.shutdown().await;
                }
                shared.closed.store(true, Ordering::SeqCst);
                return;
            }
            if has_deferred_bulk {
                if let Some(wait) = bulk_wait {
                    tokio::select! {
                        _ = shared.notify.notified() => {}
                        _ = tokio::time::sleep(wait) => {}
                    }
                    continue;
                }
            }
            shared.notify.notified().await;
            continue;
        };

        if frame.encrypt && send_cipher.is_none() {
            while let Ok(cmd) = control_rx.try_recv() {
                match cmd {
                    WriterControl::EnableEncryption(c) => {
                        send_cipher = Some(c);
                        send_seq = 0;
                        break;
                    }
                    WriterControl::HotSwapTransport {
                        transport: new_transport,
                        send_cipher: new_cipher,
                    } => {
                        let old = std::mem::replace(&mut transport, new_transport);
                        retire_old_writer_transport(old);
                        send_cipher = Some(new_cipher);
                        send_seq = 0;
                        break;
                    }
                    _ => {}
                }
            }
        }

        match &mut transport {
            WriterTransport::Tcp(write_half) => {
                let wire_bytes = if frame.encrypt {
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
                let mut swapped_during_write: Option<(WriterTransport, Aes256GcmCipher)> = None;
                let mut shutdown_during_write = false;
                let write_res = tokio::select! {
                    r = write_half.write_all(&wire_bytes) => Some(r),
                    maybe_cmd = control_rx.recv() => {
                        match maybe_cmd {
                            Some(WriterControl::HotSwapTransport {
                                transport: new_transport,
                                send_cipher: new_cipher,
                            }) => {
                                swapped_during_write = Some((new_transport, new_cipher));
                            }
                            Some(WriterControl::Shutdown) => {
                                shutdown_during_write = true;
                            }
                            Some(WriterControl::EnableEncryption(c)) => {
                                send_cipher = Some(c);
                                send_seq = 0;
                            }
                            Some(WriterControl::SetTcpSendBufferSize(_)) | None => {}
                        }
                        None
                    }
                };
                if is_media {
                    shared
                        .in_flight_write_bytes
                        .fetch_sub(wire_bytes.len(), Ordering::Relaxed);
                }
                if shutdown_during_write {
                    if let WriterTransport::Tcp(ref mut wh) = transport {
                        let _ = wh.shutdown().await;
                    }
                    shared.closed.store(true, Ordering::SeqCst);
                    return;
                }
                if let Some((new_transport, new_cipher)) = swapped_during_write {
                    let old = std::mem::replace(&mut transport, new_transport);
                    retire_old_writer_transport(old);
                    send_cipher = Some(new_cipher);
                    send_seq = 0;
                    media_frame_seq = 1;
                    media_pkt_seq = 1;
                    last_sndbuf = 64 * 1024;
                    if frame.priority == PacketPriority::Critical {
                        shared.queue.lock().enqueue_with_priority(
                            frame.msg_type,
                            frame.payload,
                            frame.priority,
                            frame.encrypt,
                        );
                    }
                    continue;
                }
                if let Some(Err(_)) = write_res {
                    // Before declaring the session dead on an old Relay TCP write error, check if
                    // a HotSwapTransport control command is already queued!
                    let mut recovered_swap: Option<(WriterTransport, Aes256GcmCipher)> = None;
                    while let Ok(cmd) = control_rx.try_recv() {
                        if let WriterControl::HotSwapTransport {
                            transport: new_transport,
                            send_cipher: new_cipher,
                        } = cmd
                        {
                            recovered_swap = Some((new_transport, new_cipher));
                            break;
                        }
                    }
                    if let Some((new_transport, new_cipher)) = recovered_swap {
                        let old = std::mem::replace(&mut transport, new_transport);
                        retire_old_writer_transport(old);
                        send_cipher = Some(new_cipher);
                        send_seq = 0;
                        media_frame_seq = 1;
                        media_pkt_seq = 1;
                        last_sndbuf = 64 * 1024;
                        if frame.priority == PacketPriority::Critical {
                            shared.queue.lock().enqueue_with_priority(
                                frame.msg_type,
                                frame.payload,
                                frame.priority,
                                frame.encrypt,
                            );
                        }
                        continue;
                    }
                    shared.closed.store(true, Ordering::SeqCst);
                    return;
                }
                if frame.priority == PacketPriority::Bulk {
                    last_bulk_tx = Some(Instant::now());
                } else if matches!(frame.priority, PacketPriority::Video | PacketPriority::Audio) {
                    last_media_tx = Some(Instant::now());
                }
                shared
                    .bytes_sent
                    .fetch_add(wire_bytes.len() as u64, Ordering::Relaxed);
            }
            WriterTransport::Udp(udp_writer) => {
                // Stage 4 Fast Path: zero-HoL encrypted UDP media datagrams + adaptive GF(256) RS-FEC
                let use_media_dgram = frame.encrypt
                    && shared.udp_media_datagrams_enabled.load(Ordering::Acquire)
                    && matches!(frame.msg_type, MsgType::VideoFrame | MsgType::AudioFrame)
                    && !frame.payload.is_empty()
                    && frame.payload.len() <= MAX_DATA_SHARDS * MAX_MEDIA_SHARD_BYTES;

                if use_media_dgram {
                    let Some(cipher) = &send_cipher else {
                        shared.closed.store(true, Ordering::SeqCst);
                        return;
                    };
                    let is_audio = frame.msg_type == MsgType::AudioFrame;
                    let is_key = !is_audio && serialized_video_frame_is_key(&frame.payload);
                    let data_shards_est = frame.payload.len().div_ceil(MAX_MEDIA_SHARD_BYTES);
                    let loss_rate = udp_writer.telemetry().loss_rate;
                    let parity = if is_audio {
                        usize::from(loss_rate >= 0.01)
                    } else {
                        recommended_fec_parity(data_shards_est, loss_rate, is_key)
                    };

                    if let Some((k, m, shards)) = fec_encode_frame(&frame.payload, parity) {
                        let mf_id = media_frame_seq;
                        media_frame_seq = media_frame_seq.wrapping_add(1).max(1);
                        let flags = u8::from(is_key) | (u8::from(is_audio) << 1);
                        let orig_len_be = (frame.payload.len() as u32).to_be_bytes();
                        let mut total_sent = 0u64;

                        for (shard_idx, shard) in shards.iter().enumerate() {
                            let pkt_seq = media_pkt_seq;
                            media_pkt_seq = media_pkt_seq.wrapping_add(1).max(1);
                            let meta = pack_media_header_meta(
                                frame.msg_type.code(),
                                shard_idx as u8,
                                k as u8,
                            );
                            let aad = build_media_shard_aad(
                                frame.msg_type.code(),
                                mf_id,
                                pkt_seq,
                                shard_idx as u8,
                                k as u8,
                            );
                            let Ok(ct) = cipher.encrypt(
                                MEDIA_NONCE_HIGH_BIT | pkt_seq as u64,
                                &aad,
                                shard,
                            ) else {
                                shared.closed.store(true, Ordering::SeqCst);
                                return;
                            };
                            let mut body = Vec::with_capacity(MEDIA_DATAGRAM_META_SIZE + ct.len());
                            body.push(m as u8);
                            body.extend_from_slice(&orig_len_be);
                            body.extend_from_slice(&ct);

                            if udp_writer
                                .send_media_datagram(flags, pkt_seq, mf_id, meta, &body)
                                .is_err()
                            {
                                shared.closed.store(true, Ordering::SeqCst);
                                return;
                            }
                            total_sent += (body.len() + 18) as u64;
                        }
                        shared.bytes_sent.fetch_add(total_sent, Ordering::Relaxed);
                        continue;
                    }
                }

                let wire_bytes = if frame.encrypt {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reliable_udp::PreparedUdpSocket;
    use nyan_crypto::derive_session_keys;
    use nyan_wire::{serialize_video_frame, VideoCodecType, VideoFrameMsg};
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

    #[tokio::test]
    async fn udp_secure_connection_zero_hol_fec_media_datagrams_alongside_reliable_control() {
        let sock_a = PreparedUdpSocket::bind(false).unwrap();
        let sock_b = PreparedUdpSocket::bind(false).unwrap();
        let addr_a = SocketAddr::from(([127, 0, 0, 1], sock_a.local_addr().port()));
        let addr_b = SocketAddr::from(([127, 0, 0, 1], sock_b.local_addr().port()));

        let (ch_a, ch_b) = tokio::join!(
            sock_a.punch_and_connect(
                "fec-test-token-0123456789abcdef",
                vec![addr_b],
                Duration::from_secs(3)
            ),
            sock_b.punch_and_connect(
                "fec-test-token-0123456789abcdef",
                vec![addr_a],
                Duration::from_secs(3)
            ),
        );

        let (mut a_rx, a_tx) = SecureConnection::from_udp(ch_a.unwrap());
        let (mut b_rx, b_tx) = SecureConnection::from_udp(ch_b.unwrap());

        let keys = derive_session_keys(&[9u8; 32], &[3u8; 32], &[4u8; 32]).unwrap();
        a_rx.enable_decryption(Aes256GcmCipher::new(&keys.s2c_key, &keys.s2c_salt).unwrap());
        a_tx.enable_encryption(Aes256GcmCipher::new(&keys.c2s_key, &keys.c2s_salt).unwrap())
            .unwrap();
        b_rx.enable_decryption(Aes256GcmCipher::new(&keys.c2s_key, &keys.c2s_salt).unwrap());
        b_tx.enable_encryption(Aes256GcmCipher::new(&keys.s2c_key, &keys.s2c_salt).unwrap())
            .unwrap();

        a_tx.enable_udp_media_datagrams(true);
        b_tx.enable_udp_media_datagrams(true);

        let vf_payload = serialize_video_frame(&VideoFrameMsg {
            frame_id: 77,
            timestamp_ms: 1234,
            codec: VideoCodecType::Hevc,
            width: 1920,
            height: 1080,
            monitor_index: 0,
            is_key_frame: true,
            payload: (0..9000usize).map(|i| (i & 0xFF) as u8).collect(),
        });
        a_tx.send_frame(MsgType::VideoFrame, vf_payload.clone())
            .unwrap();
        a_tx.send_frame(MsgType::Ping, b"ctrl-ping".to_vec())
            .unwrap();

        let mut got_video = false;
        let mut got_ping = false;
        for _ in 0..2 {
            let f = tokio::time::timeout(Duration::from_secs(3), b_rx.recv_frame())
                .await
                .unwrap()
                .unwrap();
            match f.msg_type {
                MsgType::VideoFrame => {
                    assert_eq!(f.payload, vf_payload);
                    got_video = true;
                }
                MsgType::Ping => {
                    assert_eq!(f.payload, b"ctrl-ping");
                    got_ping = true;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert!(got_video && got_ping);

        a_tx.close();
        b_tx.close();
    }

    #[tokio::test]
    async fn hot_swap_relay_tcp_to_p2p_udp_zero_frame_loss() {
        // 1. Start an active encrypted TCP "Relay" session.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c_res, s_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut c_rx, c_tx) = SecureConnection::from_tcp(c_res.unwrap()).unwrap();
        let (mut s_rx, s_tx) = SecureConnection::from_tcp(s_res.unwrap().0).unwrap();

        // Keep a cloned writer handle to verify clones also observe the hot-swap automatically!
        let s_tx_clone = s_tx.clone();
        assert!(!s_tx_clone.is_udp());

        let init_keys = derive_session_keys(&[11u8; 32], &[22u8; 32], &[33u8; 32]).unwrap();
        c_rx.enable_decryption(
            Aes256GcmCipher::new(&init_keys.s2c_key, &init_keys.s2c_salt).unwrap(),
        );
        c_tx.enable_encryption(
            Aes256GcmCipher::new(&init_keys.c2s_key, &init_keys.c2s_salt).unwrap(),
        )
        .unwrap();
        s_rx.enable_decryption(
            Aes256GcmCipher::new(&init_keys.c2s_key, &init_keys.c2s_salt).unwrap(),
        );
        s_tx.enable_encryption(
            Aes256GcmCipher::new(&init_keys.s2c_key, &init_keys.s2c_salt).unwrap(),
        )
        .unwrap();

        // Exchange frames on Relay TCP before upgrade.
        s_tx.send_frame(MsgType::Ping, b"before-upgrade-relay".to_vec())
            .unwrap();
        let f0 = c_rx.recv_frame().await.unwrap();
        assert_eq!(f0.payload, b"before-upgrade-relay");

        // Queue one more in-flight Relay frame right before hot-swapping to verify make-before-break drain!
        s_tx.send_frame(MsgType::Pong, b"in-flight-on-relay".to_vec())
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 2. Background P2P UDP punch succeeds!
        let sock_host = PreparedUdpSocket::bind(false).unwrap();
        let sock_client = PreparedUdpSocket::bind(false).unwrap();
        let h_addr = SocketAddr::from(([127, 0, 0, 1], sock_host.local_addr().port()));
        let c_addr = SocketAddr::from(([127, 0, 0, 1], sock_client.local_addr().port()));
        let session_token = "hot-upgrade-token-9988776655443322";

        let (ch_host, ch_client) = tokio::join!(
            sock_host.punch_and_connect(session_token, vec![c_addr], Duration::from_secs(3)),
            sock_client.punch_and_connect(session_token, vec![h_addr], Duration::from_secs(3)),
        );

        // 3. Authenticated "NYUP" mutual HMAC handshake & epoch=1 key derivation.
        let (h_upg, c_upg) = tokio::join!(
            perform_path_upgrade_handshake_udp(
                ch_host.unwrap(),
                &init_keys.auth_key,
                1,
                true,
                session_token,
                Duration::from_secs(2)
            ),
            perform_path_upgrade_handshake_udp(
                ch_client.unwrap(),
                &init_keys.auth_key,
                1,
                false,
                session_token,
                Duration::from_secs(2)
            ),
        );
        let (h_udp_rx, h_udp_tx, h_leftover, h_keys) = h_upg.unwrap();
        let (c_udp_rx, c_udp_tx, c_leftover, c_keys) = c_upg.unwrap();
        assert_eq!(h_keys.s2c_key, c_keys.s2c_key);
        assert_ne!(h_keys.s2c_key, init_keys.s2c_key);

        // 4. Hot-swap both sides live!
        s_rx.hot_swap_to_udp(
            h_udp_rx,
            h_udp_tx.clone(),
            Aes256GcmCipher::new(&h_keys.c2s_key, &h_keys.c2s_salt).unwrap(),
            h_leftover,
        );
        s_tx.hot_swap_to_udp(
            h_udp_tx,
            Aes256GcmCipher::new(&h_keys.s2c_key, &h_keys.s2c_salt).unwrap(),
        )
        .unwrap();

        c_rx.hot_swap_to_udp(
            c_udp_rx,
            c_udp_tx.clone(),
            Aes256GcmCipher::new(&c_keys.s2c_key, &c_keys.s2c_salt).unwrap(),
            c_leftover,
        );
        c_tx.hot_swap_to_udp(
            c_udp_tx,
            Aes256GcmCipher::new(&c_keys.c2s_key, &c_keys.c2s_salt).unwrap(),
        )
        .unwrap();

        assert!(s_tx_clone.is_udp(), "cloned SecureWriter must reflect P2P UDP");
        assert!(c_tx.is_udp());
        s_tx.enable_udp_media_datagrams(true);
        c_tx.enable_udp_media_datagrams(true);

        // 5. Send encrypted control + FEC VideoFrame over the hot-upgraded P2P UDP channel!
        let vf_payload = serialize_video_frame(&VideoFrameMsg {
            frame_id: 101,
            timestamp_ms: 4200,
            codec: VideoCodecType::Hevc,
            width: 1920,
            height: 1080,
            monitor_index: 0,
            is_key_frame: true,
            payload: vec![0xAB; 6000],
        });
        s_tx_clone
            .send_frame(MsgType::VideoFrame, vf_payload.clone())
            .unwrap();
        s_tx_clone
            .send_frame(MsgType::Ping, b"after-upgrade-p2p-udp".to_vec())
            .unwrap();

        // Client receives BOTH the in-flight Relay frame AND both new P2P UDP frames (zero loss!)
        let mut got_inflight = false;
        let mut got_new_ping = false;
        let mut got_new_video = false;
        for _ in 0..3 {
            let f = tokio::time::timeout(Duration::from_secs(3), c_rx.recv_frame())
                .await
                .unwrap()
                .unwrap();
            match f.msg_type {
                MsgType::Pong if f.payload == b"in-flight-on-relay" => got_inflight = true,
                MsgType::Ping if f.payload == b"after-upgrade-p2p-udp" => got_new_ping = true,
                MsgType::VideoFrame if f.payload == vf_payload => got_new_video = true,
                other => panic!("unexpected frame after hot-swap: {other:?}"),
            }
        }
        assert!(got_inflight && got_new_ping && got_new_video);

        // Client -> Host direction over upgraded P2P UDP
        c_tx.send_frame(MsgType::Ping, b"client-to-host-p2p".to_vec())
            .unwrap();
        let back = tokio::time::timeout(Duration::from_secs(2), s_rx.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(back.payload, b"client-to-host-p2p");

        s_tx.close();
        c_tx.close();
    }

    #[tokio::test]
    async fn hot_swap_relay_tcp_to_p2p_tcp_and_rejects_bad_hmac() {
        let l_relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (rc, rs) = tokio::join!(
            TcpStream::connect(l_relay.local_addr().unwrap()),
            l_relay.accept()
        );
        let (mut c_rx, c_tx) = SecureConnection::from_tcp(rc.unwrap()).unwrap();
        let (mut s_rx, s_tx) = SecureConnection::from_tcp(rs.unwrap().0).unwrap();

        let keys0 = derive_session_keys(&[5u8; 32], &[6u8; 32], &[7u8; 32]).unwrap();
        c_rx.enable_decryption(Aes256GcmCipher::new(&keys0.s2c_key, &keys0.s2c_salt).unwrap());
        c_tx.enable_encryption(Aes256GcmCipher::new(&keys0.c2s_key, &keys0.c2s_salt).unwrap())
            .unwrap();
        s_rx.enable_decryption(Aes256GcmCipher::new(&keys0.c2s_key, &keys0.c2s_salt).unwrap());
        s_tx.enable_encryption(Aes256GcmCipher::new(&keys0.s2c_key, &keys0.s2c_salt).unwrap())
            .unwrap();

        // Tampered auth_key must be rejected by NYUP handshake
        let l_bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (bc, bs) = tokio::join!(
            TcpStream::connect(l_bad.local_addr().unwrap()),
            l_bad.accept()
        );
        let wrong_key = [0xFFu8; 32];
        let (bad_h, bad_c) = tokio::join!(
            perform_path_upgrade_handshake_tcp(
                bs.unwrap().0,
                &keys0.auth_key,
                1,
                true,
                "tok-bad",
                Duration::from_secs(2)
            ),
            perform_path_upgrade_handshake_tcp(
                bc.unwrap(),
                &wrong_key,
                1,
                false,
                "tok-bad",
                Duration::from_secs(2)
            ),
        );
        assert!(bad_h.is_err() && bad_c.is_err());

        // Valid P2P TCP hot-swap
        let l_p2p = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (pc, ps) = tokio::join!(
            TcpStream::connect(l_p2p.local_addr().unwrap()),
            l_p2p.accept()
        );
        let (ok_h, ok_c) = tokio::join!(
            perform_path_upgrade_handshake_tcp(
                ps.unwrap().0,
                &keys0.auth_key,
                1,
                true,
                "tok-p2p-tcp",
                Duration::from_secs(2)
            ),
            perform_path_upgrade_handshake_tcp(
                pc.unwrap(),
                &keys0.auth_key,
                1,
                false,
                "tok-p2p-tcp",
                Duration::from_secs(2)
            ),
        );
        let (h_stream, h_keys) = ok_h.unwrap();
        let (c_stream, c_keys) = ok_c.unwrap();
        let h_peer = h_stream.peer_addr().unwrap();
        let c_peer = c_stream.peer_addr().unwrap();
        let (h_r, h_w) = h_stream.into_split();
        let (c_r, c_w) = c_stream.into_split();

        s_rx.hot_swap_to_tcp(
            h_r,
            Aes256GcmCipher::new(&h_keys.c2s_key, &h_keys.c2s_salt).unwrap(),
        );
        s_tx.hot_swap_to_tcp(
            h_w,
            h_peer,
            Aes256GcmCipher::new(&h_keys.s2c_key, &h_keys.s2c_salt).unwrap(),
        )
        .unwrap();
        c_rx.hot_swap_to_tcp(
            c_r,
            Aes256GcmCipher::new(&c_keys.s2c_key, &c_keys.s2c_salt).unwrap(),
        );
        c_tx.hot_swap_to_tcp(
            c_w,
            c_peer,
            Aes256GcmCipher::new(&c_keys.c2s_key, &c_keys.c2s_salt).unwrap(),
        )
        .unwrap();

        s_tx.send_frame(MsgType::Ping, b"p2p-tcp-live".to_vec())
            .unwrap();
        let f = tokio::time::timeout(Duration::from_secs(2), c_rx.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.payload, b"p2p-tcp-live");

        s_tx.close();
        c_tx.close();
    }
}
