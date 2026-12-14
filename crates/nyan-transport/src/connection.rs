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
use crate::fec::{
    build_media_shard_aad, fec_encode_frame, pack_media_header_meta, recommended_fec_parity,
    MediaDatagramReassembler, MAX_DATA_SHARDS, MAX_MEDIA_SHARD_BYTES, MEDIA_DATAGRAM_META_SIZE,
    MEDIA_NONCE_HIGH_BIT,
};
use crate::qos::{encode_wire_frame, FrameDecoder, FramingError, PriorityFrameQueue};
use crate::reliable_udp::{
    ReliableUdpChannel, ReliableUdpReader, ReliableUdpWriter, UdpIncomingEvent,
};
use nyan_crypto::{build_frame_aad, Aes256GcmCipher, CryptoError};
use nyan_wire::{serialized_video_frame_is_key, MsgType, PacketPriority};
use parking_lot::Mutex;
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
    udp_media_datagrams_enabled: AtomicBool,
    closed: AtomicBool,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    in_flight_write_bytes: AtomicUsize,
    fec_recovered_rx: AtomicU64,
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

    /// Enables Stage 4 zero-HoL encrypted UDP media datagrams + adaptive GF(256) RS-FEC
    /// for `VideoFrame` and `AudioFrame` on P2P UDP connections once both peers negotiate support.
    pub fn enable_udp_media_datagrams(&self, enabled: bool) {
        if self.is_udp {
            self.shared
                .udp_media_datagrams_enabled
                .store(enabled, Ordering::Release);
        }
    }

    pub fn udp_media_datagrams_enabled(&self) -> bool {
        self.is_udp && self.shared.udp_media_datagrams_enabled.load(Ordering::Acquire)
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
    udp_ack_writer: Option<ReliableUdpWriter>,
    media_reassembler: MediaDatagramReassembler,
    last_media_ack: Instant,
    media_rx_since_ack: u32,
}

impl SecureReader {
    /// Installs AES-256-GCM decryption for all subsequent frames returned by `recv_frame`.
    pub fn enable_decryption(&mut self, cipher: Aes256GcmCipher) {
        self.recv_cipher = Some(cipher);
        self.recv_seq = 0;
    }

    /// Receives and decodes (and decrypts, once enabled) the next protocol frame.
    /// On P2P UDP connections, concurrently receives reliable ordered stream frames AND
    /// zero-HoL RS-FEC media datagrams without ever blocking video/audio behind stream retransmits.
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
                    let Some(event) = udp_rx.recv_any().await else {
                        self.shared.closed.store(true, Ordering::SeqCst);
                        return Err(ConnectionError::Closed);
                    };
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
                                    if let (Some(ack_w), Some(stats)) =
                                        (&self.udp_ack_writer, self.media_reassembler.take_ack_stats())
                                    {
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
                                        self.shared
                                            .fec_recovered_rx
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    return Ok(IncomingFrame {
                                        msg_type: done.msg_type,
                                        payload: done.payload,
                                    });
                                }
                            }
                        }
                        UdpIncomingEvent::StreamChunk(chunk) => {
                            self.shared
                                .bytes_received
                                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                            self.decoder.push(&chunk);
                        }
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
            closed: AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            in_flight_write_bytes: AtomicUsize::new(0),
            fec_recovered_rx: AtomicU64::new(0),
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
            udp_ack_writer: None,
            media_reassembler: MediaDatagramReassembler::new(),
            last_media_ack: Instant::now(),
            media_rx_since_ack: 0,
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
            udp_media_datagrams_enabled: AtomicBool::new(false),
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
            run_udp_writer_loop(task_udp, task_shared, control_rx).await;
        });

        let reader = SecureReader {
            transport: ReaderTransport::Udp(udp_reader),
            decoder: FrameDecoder::new(),
            recv_cipher: None,
            recv_seq: 0,
            read_buf: Vec::new(),
            shared: Arc::clone(&shared),
            udp_ack_writer: Some(udp_writer.clone()),
            media_reassembler: MediaDatagramReassembler::new(),
            last_media_ack: Instant::now(),
            media_rx_since_ack: 0,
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
    let mut last_media_tx: Option<Instant> = None;
    let mut last_bulk_tx: Option<Instant> = None;

    loop {
        // Apply pending control commands (without reordering ahead of queued plaintext frames).
        while let Ok(cmd) = control_rx.try_recv() {
            match cmd {
                WriterControl::EnableEncryption(c) => {
                    send_cipher = Some(c);
                    send_seq = 0;
                }
                WriterControl::SetTcpSendBufferSize(sz) => {
                    let clamped = sz.clamp(32 * 1024, 1024 * 1024);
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

        // On narrow links (ABR reduced SO_SNDBUF <= 64 KB) while media is actively streaming,
        // pace Bulk frames (FileTransfer/Clipboard) to prevent background uploads from filling
        // relay/kernel buffers and inflating video latency.
        let narrow_media_active = last_sndbuf <= 64 * 1024
            && last_media_tx.is_some_and(|t| t.elapsed() < Duration::from_millis(250));
        let bulk_pacing_interval = Duration::from_millis(200);
        let bulk_wait = if narrow_media_active {
            last_bulk_tx.and_then(|t| bulk_pacing_interval.checked_sub(t.elapsed()))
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
            if shared.closed.load(Ordering::Relaxed) {
                let _ = write_half.shutdown().await;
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
        if frame.priority == PacketPriority::Bulk {
            last_bulk_tx = Some(Instant::now());
        } else if matches!(frame.priority, PacketPriority::Video | PacketPriority::Audio) {
            last_media_tx = Some(Instant::now());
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
    let mut media_frame_seq: u32 = 1;
    let mut media_pkt_seq: u32 = 1;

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

        if frame.encrypt && send_cipher.is_none() {
            while let Ok(cmd) = control_rx.try_recv() {
                if let WriterControl::EnableEncryption(c) = cmd {
                    send_cipher = Some(c);
                    send_seq = 0;
                    break;
                }
            }
        }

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
                    let Ok(ct) = cipher.encrypt(MEDIA_NONCE_HIGH_BIT | pkt_seq as u64, &aad, shard)
                    else {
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

    #[tokio::test]
    async fn udp_secure_connection_zero_hol_fec_media_datagrams_alongside_reliable_control() {
        use crate::reliable_udp::PreparedUdpSocket;
        use nyan_wire::{serialize_video_frame, VideoCodecType, VideoFrameMsg};

        let sock_a = PreparedUdpSocket::bind(false).unwrap();
        let sock_b = PreparedUdpSocket::bind(false).unwrap();
        let addr_a = SocketAddr::from(([127, 0, 0, 1], sock_a.local_addr().port()));
        let addr_b = SocketAddr::from(([127, 0, 0, 1], sock_b.local_addr().port()));

        let (ch_a, ch_b) = tokio::join!(
            sock_a.punch_and_connect("fec-test-token-0123456789abcdef", vec![addr_b], Duration::from_secs(3)),
            sock_b.punch_and_connect("fec-test-token-0123456789abcdef", vec![addr_a], Duration::from_secs(3)),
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

        // Send a multi-shard encrypted VideoFrame (goes over PKT_MEDIA_DATAGRAM + RS-FEC)
        // AND a reliable control Ping frame simultaneously!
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
}
