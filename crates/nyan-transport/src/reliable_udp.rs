//! Delay-aware, paced Reliable UDP channel with P2P hole-punching.
//!
//! Wire-compatible with C++ `ReliableUdpChannel` and Android `ReliableUdpChannel.kt`:
//! - 18-byte big-endian header:
//!   `[u16 magic 0x4E55 ("NU")][u8 pkt_type][u8 flags=0][u32 seq][u32 ack][u32 sack_mask][u16 payload_len]`
//! - Max data payload per datagram: `1160` bytes (MTU-safe over IPv4/IPv6 + PPPoE + NAT).
//! - Hole-punch payload: `"NYAN-PUNCH:" + session_token`.
//!
//! Low-bandwidth / low-latency improvements over pure loss-based AIMD:
//! - `MIN_CWND = 4.0`, `INITIAL_CWND = 14.0`, `MAX_CWND = 192.0`.
//! - Windowed 20s `min_rtt` + queuing delay (`srtt - min_rtt`) congestion avoidance.
//! - Token-bucket packet pacing (4ms tick, burst cap 4 packets) eliminating narrow-link drops.
//! - Early Retransmit + Tail Loss Probe (TLP) for fast recovery on small windows.
//! - Coalesced / delayed ACK (every 2nd in-order packet or 8ms timer; immediate on SACK gap).

use crate::abr::TransportTelemetry;
use crate::fec::{PKT_MEDIA_ACK, PKT_MEDIA_DATAGRAM};
use parking_lot::RwLock;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};

pub const UDP_MAGIC: u16 = 0x4E55; // "NU"
pub const UDP_HEADER_SIZE: usize = 18;
pub const UDP_MAX_CHUNK_SIZE: usize = 1160;
pub const UDP_SOCKET_BUF_SIZE: usize = 512 * 1024;
pub(crate) const PUNCH_PREFIX: &[u8] = b"NYAN-PUNCH:";

pub(crate) const PKT_PUNCH: u8 = 1;
pub(crate) const PKT_PUNCH_ACK: u8 = 2;
const PKT_DATA: u8 = 3;
const PKT_ACK: u8 = 4;
const PKT_KEEPALIVE: u8 = 5;
const PKT_CLOSE: u8 = 6;

const MIN_CWND: f64 = 4.0;
const INITIAL_CWND: f64 = 14.0;
const MAX_CWND: f64 = 192.0;
const MAX_PACING_BURST_PKTS: f64 = 16.0;
const MAX_UNSENT_MEDIA_PKTS: usize = 512;
const MIN_RTO_MS: u64 = 40;
const MAX_RTO_MS: u64 = 1500;
const KEEPALIVE_INTERVAL_MS: u64 = 2500;
const IDLE_TIMEOUT_MS: u64 = 15_000;

#[inline]
fn next_nonzero_seq(seq: u32) -> u32 {
    let n = seq.wrapping_add(1);
    if n == 0 { 1 } else { n }
}

#[inline]
fn add_nonzero_seq(base: u32, offset: u32) -> u32 {
    let mut s = base;
    for _ in 0..offset {
        s = next_nonzero_seq(s);
    }
    s
}

#[derive(Debug, Error)]
pub enum UdpChannelError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("P2P UDP hole-punch timed out")]
    PunchTimeout,
    #[error("no valid peer endpoints provided")]
    NoEndpoints,
    #[error("channel closed")]
    Closed,
}

/// Parses `"ip:port"` or `"[ipv6]:port"` endpoint strings.
pub fn parse_udp_endpoint(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Some(addr);
    }
    None
}

/// Returns true if the IPv6 address is Global Unicast (`2000::/3`).
pub fn is_global_unicast_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    (seg0 & 0xE000) == 0x2000
}

/// Sorts candidate UDP endpoints prioritizing global unicast IPv6 (`2000::/3`),
/// then other IPv6, then IPv4, preserving relative order within tiers.
pub fn sort_endpoints_ipv6_first(endpoints: &mut [SocketAddr]) {
    endpoints.sort_by_key(|addr| match addr.ip() {
        IpAddr::V6(v6) if is_global_unicast_v6(v6) => 0u8,
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => 1u8,
        _ => 2u8,
    });
}

pub(crate) fn bind_dual_stack_udp(prefer_v6: bool) -> io::Result<(UdpSocket, bool)> {
    if prefer_v6 {
        if let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
            let _ = sock.set_only_v6(false);
            let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_SIZE);
            let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_SIZE);
            let _ = sock.set_nonblocking(true);
            let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
            if sock.bind(&SockAddr::from(bind_addr)).is_ok() {
                let std_sock: std::net::UdpSocket = sock.into();
                return Ok((UdpSocket::from_std(std_sock)?, true));
            }
        }
    }
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_SIZE);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_SIZE);
    let _ = sock.set_nonblocking(true);
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    sock.bind(&SockAddr::from(bind_addr))?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok((UdpSocket::from_std(std_sock)?, false))
}

pub fn adapt_target_addr(socket_is_v6: bool, addr: SocketAddr) -> Option<SocketAddr> {
    match (socket_is_v6, addr) {
        (true, SocketAddr::V6(v6)) => Some(SocketAddr::V6(v6)),
        (true, SocketAddr::V4(v4)) => Some(SocketAddr::V6(SocketAddrV6::new(
            v4.ip().to_ipv6_mapped(),
            v4.port(),
            0,
            0,
        ))),
        (false, SocketAddr::V4(v4)) => Some(SocketAddr::V4(v4)),
        (false, SocketAddr::V6(v6)) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip4| SocketAddr::new(IpAddr::V4(ip4), v6.port())),
    }
}

fn encode_packet_with_flags(
    pkt_type: u8,
    flags: u8,
    seq: u32,
    ack: u32,
    sack_mask: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(UDP_HEADER_SIZE + payload.len());
    buf.extend_from_slice(&UDP_MAGIC.to_be_bytes());
    buf.push(pkt_type);
    buf.push(flags);
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&ack.to_be_bytes());
    buf.extend_from_slice(&sack_mask.to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

pub(crate) fn encode_packet(
    pkt_type: u8,
    seq: u32,
    ack: u32,
    sack_mask: u32,
    payload: &[u8],
) -> Vec<u8> {
    encode_packet_with_flags(pkt_type, 0, seq, ack, sack_mask, payload)
}

#[derive(Debug)]
pub(crate) struct ParsedPacket<'a> {
    pub(crate) pkt_type: u8,
    pub(crate) flags: u8,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) sack_mask: u32,
    pub(crate) payload: &'a [u8],
}

pub(crate) fn decode_packet(raw: &[u8]) -> Option<ParsedPacket<'_>> {
    if raw.len() < UDP_HEADER_SIZE {
        return None;
    }
    let magic = u16::from_be_bytes([raw[0], raw[1]]);
    if magic != UDP_MAGIC {
        return None;
    }
    let pkt_type = raw[2];
    let flags = raw[3];
    let seq = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let ack = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let sack_mask = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let payload_len = u16::from_be_bytes([raw[16], raw[17]]) as usize;
    if raw.len() < UDP_HEADER_SIZE + payload_len {
        return None;
    }
    Some(ParsedPacket {
        pkt_type,
        flags,
        seq,
        ack,
        sack_mask,
        payload: &raw[UDP_HEADER_SIZE..UDP_HEADER_SIZE + payload_len],
    })
}

/// Incoming zero-HoL `PKT_MEDIA_DATAGRAM` packet extracted straight from the P2P UDP socket.
#[derive(Debug, Clone)]
pub struct IncomingMediaDatagram {
    pub flags: u8,
    pub media_pkt_seq: u32,
    pub media_frame_id: u32,
    pub header_meta: u32,
    pub payload: Vec<u8>,
}

struct OutgoingMediaDatagram {
    raw_bytes: Vec<u8>,
    immediate: bool,
}

struct InFlightChunk {
    seq: u32,
    data: Vec<u8>,
    first_sent: Instant,
    last_sent: Instant,
    retransmits: u32,
    sacked: bool,
    dup_ack_hits: u32,
}

/// Async reliable ordered byte-stream over UDP with P2P hole-punching and delay-aware pacing.
pub struct ReliableUdpChannel {
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    tx_queue: mpsc::UnboundedSender<Vec<u8>>,
    tx_media_queue: mpsc::UnboundedSender<OutgoingMediaDatagram>,
    rx_stream: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    rx_media_stream: Option<mpsc::UnboundedReceiver<IncomingMediaDatagram>>,
    pending_bytes: Arc<AtomicUsize>,
    media_pending_bytes: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    telemetry: Arc<RwLock<TransportTelemetry>>,
}

/// Cloneable writer/telemetry handle split from `ReliableUdpChannel`.
#[derive(Clone)]
pub struct ReliableUdpWriter {
    peer_addr: SocketAddr,
    tx_queue: mpsc::UnboundedSender<Vec<u8>>,
    tx_media_queue: mpsc::UnboundedSender<OutgoingMediaDatagram>,
    pending_bytes: Arc<AtomicUsize>,
    media_pending_bytes: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    telemetry: Arc<RwLock<TransportTelemetry>>,
}

pub struct ReliableUdpReader {
    rx_stream: mpsc::UnboundedReceiver<Vec<u8>>,
    rx_media_stream: mpsc::UnboundedReceiver<IncomingMediaDatagram>,
}

impl ReliableUdpWriter {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn send_bytes(&self, data: &[u8]) -> Result<(), UdpChannelError> {
        if self.closed.load(Ordering::Relaxed) || data.is_empty() {
            if data.is_empty() {
                return Ok(());
            }
            return Err(UdpChannelError::Closed);
        }
        self.pending_bytes.fetch_add(data.len(), Ordering::Relaxed);
        self.tx_queue
            .send(data.to_vec())
            .map_err(|_| UdpChannelError::Closed)
    }

    /// Sends one zero-HoL `PKT_MEDIA_DATAGRAM` shard over the established P2P UDP socket.
    pub fn send_media_datagram(
        &self,
        flags: u8,
        media_pkt_seq: u32,
        media_frame_id: u32,
        header_meta: u32,
        payload: &[u8],
    ) -> Result<(), UdpChannelError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(UdpChannelError::Closed);
        }
        let raw_bytes = encode_packet_with_flags(
            PKT_MEDIA_DATAGRAM,
            flags,
            media_pkt_seq,
            media_frame_id,
            header_meta,
            payload,
        );
        let raw_len = raw_bytes.len();
        self.media_pending_bytes.fetch_add(raw_len, Ordering::Relaxed);
        if self
            .tx_media_queue
            .send(OutgoingMediaDatagram {
                raw_bytes,
                immediate: false,
            })
            .is_err()
        {
            self.media_pending_bytes.fetch_sub(
                raw_len.min(self.media_pending_bytes.load(Ordering::Relaxed)),
                Ordering::Relaxed,
            );
            return Err(UdpChannelError::Closed);
        }
        Ok(())
    }

    /// Sends a lightweight `PKT_MEDIA_ACK` telemetry packet reporting datagram loss & FEC recovery.
    pub fn send_media_ack(
        &self,
        highest_completed_frame_id: u32,
        rx_delta: u32,
        lost_delta: u32,
        fec_recovered_delta: u32,
    ) -> Result<(), UdpChannelError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(UdpChannelError::Closed);
        }
        let raw_bytes = encode_packet_with_flags(
            PKT_MEDIA_ACK,
            0,
            highest_completed_frame_id,
            rx_delta,
            lost_delta,
            &fec_recovered_delta.to_be_bytes(),
        );
        self.tx_media_queue
            .send(OutgoingMediaDatagram {
                raw_bytes,
                immediate: true,
            })
            .map_err(|_| UdpChannelError::Closed)
    }

    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes.load(Ordering::Relaxed)
    }

    pub fn reliable_pending_bytes(&self) -> usize {
        self.pending_bytes.load(Ordering::Relaxed)
    }

    pub fn media_pending_bytes(&self) -> usize {
        self.media_pending_bytes.load(Ordering::Relaxed)
    }

    pub fn telemetry(&self) -> TransportTelemetry {
        *self.telemetry.read()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_notify.notify_waiters();
    }
}

pub enum UdpIncomingEvent {
    StreamChunk(Vec<u8>),
    MediaDatagram(IncomingMediaDatagram),
}

impl ReliableUdpReader {
    pub async fn recv_chunk(&mut self) -> Option<Vec<u8>> {
        self.rx_stream.recv().await
    }

    pub async fn recv_media_datagram(&mut self) -> Option<IncomingMediaDatagram> {
        self.rx_media_stream.recv().await
    }

    pub async fn recv_any(&mut self) -> Option<UdpIncomingEvent> {
        tokio::select! {
            biased;
            m = self.rx_media_stream.recv() => m.map(UdpIncomingEvent::MediaDatagram),
            c = self.rx_stream.recv() => c.map(UdpIncomingEvent::StreamChunk),
        }
    }
}

/// A pre-bound UDP socket ready to publish its local/STUN endpoint and later perform hole-punching.
pub struct PreparedUdpSocket {
    socket: UdpSocket,
    is_v6: bool,
    local_addr: SocketAddr,
}

impl PreparedUdpSocket {
    pub fn bind(prefer_v6: bool) -> io::Result<Self> {
        let (socket, is_v6) = bind_dual_stack_udp(prefer_v6)?;
        let local_addr = socket.local_addr()?;
        Ok(Self {
            socket,
            is_v6,
            local_addr,
        })
    }

    pub fn from_std(std_sock: std::net::UdpSocket) -> io::Result<Self> {
        std_sock.set_nonblocking(true)?;
        let local_addr = std_sock.local_addr()?;
        let is_v6 = local_addr.is_ipv6();
        let sock_ref = socket2::SockRef::from(&std_sock);
        let _ = sock_ref.set_recv_buffer_size(UDP_SOCKET_BUF_SIZE);
        let _ = sock_ref.set_send_buffer_size(UDP_SOCKET_BUF_SIZE);
        let socket = UdpSocket::from_std(std_sock)?;
        Ok(Self {
            socket,
            is_v6,
            local_addr,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    pub fn is_v6(&self) -> bool {
        self.is_v6
    }

    pub(crate) fn into_parts(self) -> (UdpSocket, bool, SocketAddr) {
        (self.socket, self.is_v6, self.local_addr)
    }

    /// Executes bidirectional UDP hole-punching against candidate endpoints and upgrades into
    /// a running `ReliableUdpChannel`.
    pub async fn punch_and_connect(
        self,
        session_token: &str,
        mut candidates: Vec<SocketAddr>,
        timeout: Duration,
    ) -> Result<ReliableUdpChannel, UdpChannelError> {
        if candidates.is_empty() {
            return Err(UdpChannelError::NoEndpoints);
        }
        sort_endpoints_ipv6_first(&mut candidates);
        let adapted_targets: Vec<SocketAddr> = candidates
            .into_iter()
            .filter_map(|c| adapt_target_addr(self.is_v6, c))
            .collect();
        if adapted_targets.is_empty() {
            return Err(UdpChannelError::NoEndpoints);
        }

        // Wire-compatible with Android & C++ ReliableUdpChannel: raw ASCII session_token
        // (also accepts legacy "NYAN-PUNCH:<token>" on receive for full interoperability).
        let punch_payload = session_token.as_bytes().to_vec();
        let mut legacy_punch_payload = Vec::with_capacity(PUNCH_PREFIX.len() + session_token.len());
        legacy_punch_payload.extend_from_slice(PUNCH_PREFIX);
        legacy_punch_payload.extend_from_slice(session_token.as_bytes());

        let punch_pkt = encode_packet(PKT_PUNCH, 0, 0, 0, &punch_payload);
        let punch_ack_pkt = encode_packet(PKT_PUNCH_ACK, 0, 0, 0, &punch_payload);

        let deadline = tokio::time::Instant::now() + timeout;
        let mut resend_tick = tokio::time::interval(Duration::from_millis(60));
        let mut recv_buf = [0u8; 2048];
        let mut peer_addr: Option<SocketAddr> = None;
        let mut got_peer_punch = false;

        // Initial burst to open local NAT mapping immediately.
        for &target in &adapted_targets {
            let _ = self.socket.send_to(&punch_pkt, target).await;
        }

        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    if peer_addr.is_some() && got_peer_punch {
                        break;
                    }
                    return Err(UdpChannelError::PunchTimeout);
                }
                _ = resend_tick.tick() => {
                    for &target in &adapted_targets {
                        let _ = self.socket.send_to(&punch_pkt, target).await;
                    }
                    if let Some(peer) = peer_addr {
                        let _ = self.socket.send_to(&punch_ack_pkt, peer).await;
                    }
                }
                res = self.socket.recv_from(&mut recv_buf) => {
                    let Ok((n, from)) = res else { continue };
                    if let Some(pkt) = decode_packet(&recv_buf[..n]) {
                        let matches_token = pkt.payload == punch_payload.as_slice()
                            || pkt.payload == legacy_punch_payload.as_slice();
                        if matches_token {
                            let reply_ack = encode_packet(PKT_PUNCH_ACK, 0, 0, 0, pkt.payload);
                            if pkt.pkt_type == PKT_PUNCH {
                                peer_addr = Some(from);
                                got_peer_punch = true;
                                let _ = self.socket.send_to(&reply_ack, from).await;
                                let _ = self.socket.send_to(&punch_pkt, from).await;
                            } else if pkt.pkt_type == PKT_PUNCH_ACK {
                                peer_addr = Some(from);
                                let _ = self.socket.send_to(&reply_ack, from).await;
                                break;
                            }
                        }
                    }
                }
            }
        }

        let established_peer = peer_addr.ok_or(UdpChannelError::PunchTimeout)?;
        // Send one final PunchAck so peer also finishes promptly if our first ack was lost.
        let _ = self.socket.send_to(&punch_ack_pkt, established_peer).await;

        Ok(ReliableUdpChannel::spawn_established(
            self.socket,
            self.local_addr,
            established_peer,
            punch_payload,
        ))
    }
}

impl ReliableUdpChannel {
    pub(crate) fn spawn_established(
        socket: UdpSocket,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        punch_payload: Vec<u8>,
    ) -> Self {
        let (tx_queue, rx_queue) = mpsc::unbounded_channel::<Vec<u8>>();
        let (tx_media_queue, rx_media_queue) = mpsc::unbounded_channel::<OutgoingMediaDatagram>();
        let (tx_stream, rx_stream) = mpsc::unbounded_channel::<Vec<u8>>();
        let (tx_media_stream, rx_media_stream) = mpsc::unbounded_channel::<IncomingMediaDatagram>();
        let pending_bytes = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());
        let telemetry = Arc::new(RwLock::new(TransportTelemetry {
            estimated_rtt_ms: 0,
            min_rtt_ms: 0,
            queuing_delay_ms: 0,
            estimated_bandwidth_bps: 0,
            loss_rate: 0.0,
            cwnd_packets: INITIAL_CWND as f32,
            fec_recovered_frames: 0,
        }));

        let media_pending_bytes = Arc::new(AtomicUsize::new(0));
        let task_pending = Arc::clone(&pending_bytes);
        let task_media_pending = Arc::clone(&media_pending_bytes);
        let task_closed = Arc::clone(&closed);
        let task_close_notify = Arc::clone(&close_notify);
        let task_telemetry = Arc::clone(&telemetry);

        tokio::spawn(async move {
            run_udp_loop(
                socket,
                peer_addr,
                punch_payload,
                rx_queue,
                rx_media_queue,
                tx_stream,
                tx_media_stream,
                task_pending,
                task_media_pending,
                task_closed,
                task_close_notify,
                task_telemetry,
            )
            .await;
        });

        Self {
            local_addr,
            peer_addr,
            tx_queue,
            tx_media_queue,
            rx_stream: Some(rx_stream),
            rx_media_stream: Some(rx_media_stream),
            pending_bytes,
            media_pending_bytes,
            closed,
            close_notify,
            telemetry,
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn split(mut self) -> (ReliableUdpReader, ReliableUdpWriter) {
        let rx_stream = self
            .rx_stream
            .take()
            .expect("ReliableUdpChannel::split called once");
        let rx_media_stream = self
            .rx_media_stream
            .take()
            .expect("ReliableUdpChannel::split called once");
        let writer = ReliableUdpWriter {
            peer_addr: self.peer_addr,
            tx_queue: self.tx_queue,
            tx_media_queue: self.tx_media_queue,
            pending_bytes: self.pending_bytes,
            media_pending_bytes: self.media_pending_bytes,
            closed: self.closed,
            close_notify: self.close_notify,
            telemetry: self.telemetry,
        };
        (
            ReliableUdpReader {
                rx_stream,
                rx_media_stream,
            },
            writer,
        )
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_loop(
    socket: UdpSocket,
    peer_addr: SocketAddr,
    punch_payload: Vec<u8>,
    mut rx_queue: mpsc::UnboundedReceiver<Vec<u8>>,
    mut rx_media_queue: mpsc::UnboundedReceiver<OutgoingMediaDatagram>,
    tx_stream: mpsc::UnboundedSender<Vec<u8>>,
    tx_media_stream: mpsc::UnboundedSender<IncomingMediaDatagram>,
    pending_bytes: Arc<AtomicUsize>,
    media_pending_bytes: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    telemetry_out: Arc<RwLock<TransportTelemetry>>,
) {
    let mut unsent_chunks: VecDeque<Vec<u8>> = VecDeque::new();
    let mut unsent_media: VecDeque<Vec<u8>> = VecDeque::new();
    let mut in_flight: BTreeMap<u32, InFlightChunk> = BTreeMap::new();
    let mut next_send_seq: u32 = 1;
    let mut total_fec_recovered: u64 = 0;
    let mut avg_media_pkt_bytes: f64 = 1100.0;

    // Receiver reorder buffer
    let mut next_recv_seq: u32 = 1;
    let mut recv_ooo: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut ack_pending = false;
    let mut in_order_since_ack: u32 = 0;

    // Congestion control & RTT estimator (RFC 6298 + 20s min_rtt + delivery rate)
    let mut cwnd: f64 = INITIAL_CWND;
    let mut ssthresh: f64 = 64.0;
    let mut srtt_ms: f64 = 0.0;
    let mut rttvar_ms: f64 = 0.0;
    let mut rto_ms: u64 = 180;
    let mut min_rtt_window: VecDeque<(Instant, u32)> = VecDeque::new();
    let mut min_rtt_ms: u32 = 0;
    let mut last_delay_trim = Instant::now();

    // Token-bucket packet pacer (4ms tick, small burst cap = 4 packets)
    let mut pacing_tokens: f64 = MAX_PACING_BURST_PKTS;
    let mut last_pace_refill = Instant::now();

    // Delivery rate & loss tracking over sliding 500ms windows
    let mut window_start = Instant::now();
    let mut window_acked_bytes: u64 = 0;
    let mut window_sent_pkts: u64 = 0;
    let mut window_retrans_pkts: u64 = 0;
    let mut estimated_bw_bps: u32 = 0;
    let mut ewma_loss: f32 = 0.0;

    let mut last_recv = Instant::now();
    let mut last_keepalive = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(4));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut recv_buf = [0u8; 2048];
    let mut last_peer_ack: u32 = 1;
    let mut dup_ack_count: u32 = 0;

    let build_sack_mask = |expected: u32, ooo: &BTreeMap<u32, Vec<u8>>| -> u32 {
        let mut mask = 0u32;
        for bit in 0..32u32 {
            if ooo.contains_key(&add_nonzero_seq(expected, 1 + bit)) {
                mask |= 1u32 << bit;
            }
        }
        mask
    };

    loop {
        if closed.load(Ordering::Relaxed) {
            let close_pkt = encode_packet(PKT_CLOSE, 0, next_recv_seq, 0, &[]);
            let _ = socket.send_to(&close_pkt, peer_addr).await;
            break;
        }

        tokio::select! {
            biased;

            _ = close_notify.notified() => {
                let close_pkt = encode_packet(PKT_CLOSE, 0, next_recv_seq, 0, &[]);
                let _ = socket.send_to(&close_pkt, peer_addr).await;
                break;
            }

            maybe_media = rx_media_queue.recv() => {
                if let Some(m) = maybe_media {
                    if m.immediate {
                        let _ = socket.send_to(&m.raw_bytes, peer_addr).await;
                    } else {
                        // Cap comfortably above max single-frame RS-FEC shards (128+32=160) so large
                        // IDR keyframes are never truncated locally at 0% network loss.
                        while unsent_media.len() >= MAX_UNSENT_MEDIA_PKTS {
                            if let Some(dropped) = unsent_media.pop_front() {
                                media_pending_bytes.fetch_sub(
                                    dropped.len().min(media_pending_bytes.load(Ordering::Relaxed)),
                                    Ordering::Relaxed,
                                );
                            }
                        }
                        unsent_media.push_back(m.raw_bytes);
                    }
                }
            }

            maybe_data = rx_queue.recv() => {
                match maybe_data {
                    Some(data) => {
                        for chunk in data.chunks(UDP_MAX_CHUNK_SIZE) {
                            unsent_chunks.push_back(chunk.to_vec());
                        }
                    }
                    None => {
                        closed.store(true, Ordering::SeqCst);
                        let close_pkt = encode_packet(PKT_CLOSE, 0, next_recv_seq, 0, &[]);
                        let _ = socket.send_to(&close_pkt, peer_addr).await;
                        break;
                    }
                }
            }

            recv_res = socket.recv_from(&mut recv_buf) => {
                let Ok((n, from)) = recv_res else { continue };
                // Accept packets from peer (or v4/v6 mapped equivalent)
                let _ = from;
                let Some(pkt) = decode_packet(&recv_buf[..n]) else { continue };
                let now = Instant::now();
                last_recv = now;

                let mut process_ack: Option<(u32, u32, bool)> = None;

                match pkt.pkt_type {
                    PKT_PUNCH => {
                        if pkt.payload == punch_payload.as_slice() {
                            let ack_pkt = encode_packet(PKT_PUNCH_ACK, 0, 0, 0, &punch_payload);
                            let _ = socket.send_to(&ack_pkt, peer_addr).await;
                        }
                    }
                    PKT_PUNCH_ACK => {}
                    PKT_KEEPALIVE => {
                        if pkt.ack > 0 {
                            process_ack = Some((pkt.ack, pkt.sack_mask, false));
                        }
                    }
                    PKT_CLOSE => {
                        closed.store(true, Ordering::SeqCst);
                        break;
                    }
                    PKT_DATA => {
                        if pkt.ack > 0 {
                            process_ack = Some((pkt.ack, pkt.sack_mask, false));
                        }
                        let seq = pkt.seq;
                        let diff = seq.wrapping_sub(next_recv_seq) as i32;
                        if diff == 0 {
                            let _ = tx_stream.send(pkt.payload.to_vec());
                            next_recv_seq = next_nonzero_seq(next_recv_seq);
                            while let Some(buf) = recv_ooo.remove(&next_recv_seq) {
                                let _ = tx_stream.send(buf);
                                next_recv_seq = next_nonzero_seq(next_recv_seq);
                            }
                            in_order_since_ack += 1;
                            ack_pending = true;
                            if in_order_since_ack >= 2 {
                                let sack = build_sack_mask(next_recv_seq, &recv_ooo);
                                let ack_pkt = encode_packet(PKT_ACK, 0, next_recv_seq, sack, &[]);
                                let _ = socket.send_to(&ack_pkt, peer_addr).await;
                                in_order_since_ack = 0;
                                ack_pending = false;
                            }
                        } else if diff > 0 && diff < 256 {
                            recv_ooo.entry(seq).or_insert_with(|| pkt.payload.to_vec());
                            // Immediate SACK on out-of-order gap so sender triggers Fast Retransmit quickly.
                            let sack = build_sack_mask(next_recv_seq, &recv_ooo);
                            let ack_pkt = encode_packet(PKT_ACK, 0, next_recv_seq, sack, &[]);
                            let _ = socket.send_to(&ack_pkt, peer_addr).await;
                            in_order_since_ack = 0;
                            ack_pending = false;
                        } else {
                            // Duplicate / old packet -> reply with current cumulative ACK.
                            let sack = build_sack_mask(next_recv_seq, &recv_ooo);
                            let ack_pkt = encode_packet(PKT_ACK, 0, next_recv_seq, sack, &[]);
                            let _ = socket.send_to(&ack_pkt, peer_addr).await;
                        }
                    }
                    PKT_ACK => {
                        process_ack = Some((pkt.ack, pkt.sack_mask, true));
                    }
                    PKT_MEDIA_DATAGRAM => {
                        let _ = tx_media_stream.send(IncomingMediaDatagram {
                            flags: pkt.flags,
                            media_pkt_seq: pkt.seq,
                            media_frame_id: pkt.ack,
                            header_meta: pkt.sack_mask,
                            payload: pkt.payload.to_vec(),
                        });
                    }
                    PKT_MEDIA_ACK => {
                        let rx_delta = pkt.ack;
                        let lost_delta = pkt.sack_mask;
                        let fec_delta = if pkt.payload.len() >= 4 {
                            u32::from_be_bytes([
                                pkt.payload[0],
                                pkt.payload[1],
                                pkt.payload[2],
                                pkt.payload[3],
                            ])
                        } else {
                            0
                        };
                        total_fec_recovered = total_fec_recovered.saturating_add(fec_delta as u64);
                        if rx_delta > 0 {
                            // Credit delivered UDP media datagrams into delivery-rate BWE & cwnd
                            // so Stage 4 pacing never deadlocks when PKT_DATA is sparse.
                            let acked_media_bytes =
                                ((rx_delta as f64) * avg_media_pkt_bytes).round() as u64;
                            window_acked_bytes = window_acked_bytes.saturating_add(acked_media_bytes);
                            if lost_delta == 0 {
                                let grow = if cwnd < ssthresh {
                                    (rx_delta as f64 * 0.5).min(8.0)
                                } else {
                                    (rx_delta as f64 / cwnd.max(1.0)).min(4.0)
                                };
                                cwnd = (cwnd + grow).clamp(MIN_CWND, MAX_CWND);
                            }
                        }
                        let total = rx_delta.saturating_add(lost_delta);
                        if total > 0 {
                            let media_loss = (lost_delta as f32 / total as f32).clamp(0.0, 1.0);
                            ewma_loss = ewma_loss * 0.55 + media_loss * 0.45;
                            let mut t = telemetry_out.write();
                            t.loss_rate = ewma_loss;
                            t.fec_recovered_frames = total_fec_recovered;
                        }
                    }
                    _ => {}
                }

                // Process explicit PKT_ACK as well as piggybacked ACKs inside PKT_DATA / PKT_KEEPALIVE
                // (Android ReliableUdpChannel piggybacks ACKs on outgoing PKT_DATA and suppresses redundant PKT_ACK).
                if let Some((ack_num, sack, is_explicit_ack)) = process_ack {
                    // Remove all cumulatively ACKed chunks (< ack_num)
                    let mut newly_acked = 0u32;
                    let mut rtt_sample_ms: Option<f64> = None;
                    let acked_keys: Vec<u32> = in_flight
                        .keys()
                        .copied()
                        .filter(|&k| (ack_num.wrapping_sub(k) as i32) > 0)
                        .collect();

                    for k in acked_keys {
                        if let Some(chunk) = in_flight.remove(&k) {
                            pending_bytes.fetch_sub(
                                chunk.data.len().min(pending_bytes.load(Ordering::Relaxed)),
                                Ordering::Relaxed,
                            );
                            window_acked_bytes += (chunk.data.len() + UDP_HEADER_SIZE) as u64;
                            newly_acked += 1;
                            if chunk.retransmits == 0 {
                                rtt_sample_ms = Some(now.duration_since(chunk.first_sent).as_secs_f64() * 1000.0);
                            }
                        }
                    }

                    // Mark SACKed packets & track highest SACKed seq for Early Retransmit
                    let mut highest_sacked: Option<u32> = None;
                    for bit in 0..32u32 {
                        if (sack & (1u32 << bit)) != 0 {
                            let seq_s = add_nonzero_seq(ack_num, 1 + bit);
                            if let Some(ch) = in_flight.get_mut(&seq_s) {
                                if !ch.sacked {
                                    ch.sacked = true;
                                    window_acked_bytes += (ch.data.len() + UDP_HEADER_SIZE) as u64;
                                }
                                highest_sacked = Some(seq_s);
                            }
                        }
                    }

                    if let Some(sample) = rtt_sample_ms {
                        let sample = sample.clamp(1.0, 5000.0);
                        if srtt_ms == 0.0 {
                            srtt_ms = sample;
                            rttvar_ms = sample / 2.0;
                        } else {
                            let diff = (srtt_ms - sample).abs();
                            rttvar_ms = 0.75 * rttvar_ms + 0.25 * diff;
                            srtt_ms = 0.875 * srtt_ms + 0.125 * sample;
                        }
                        rto_ms = ((srtt_ms + (4.0 * rttvar_ms).max(15.0)) as u64)
                            .clamp(MIN_RTO_MS, MAX_RTO_MS);

                        let sample_u32 = sample.round().max(1.0) as u32;
                        min_rtt_window.push_back((now, sample_u32));
                        while let Some(&(ts, _)) = min_rtt_window.front() {
                            if now.duration_since(ts) > Duration::from_secs(20) {
                                min_rtt_window.pop_front();
                            } else {
                                break;
                            }
                        }
                        min_rtt_ms = min_rtt_window.iter().map(|&(_, r)| r).min().unwrap_or(sample_u32);
                    }

                    if newly_acked > 0 {
                        last_peer_ack = ack_num;
                        dup_ack_count = 0;

                        let queuing_ms = (srtt_ms as u32).saturating_sub(min_rtt_ms);
                        if queuing_ms > 25 && now.duration_since(last_delay_trim) >= Duration::from_millis(80) {
                            // Delay-aware trim before router buffer overflows!
                            let rtt_sec = (min_rtt_ms.max(10) as f64) / 1000.0;
                            let target_cwnd = if estimated_bw_bps > 0 {
                                let bdp = (estimated_bw_bps as f64 / 8.0) * rtt_sec / (UDP_MAX_CHUNK_SIZE as f64);
                                (bdp * 1.25).clamp(MIN_CWND, MAX_CWND)
                            } else {
                                (cwnd * 0.85).max(MIN_CWND)
                            };
                            cwnd = (cwnd * 0.88).max(target_cwnd).clamp(MIN_CWND, MAX_CWND);
                            ssthresh = ssthresh.min(cwnd.max(MIN_CWND));
                            last_delay_trim = now;
                        } else {
                            // Slow start or congestion avoidance
                            for _ in 0..newly_acked {
                                if cwnd < ssthresh {
                                    cwnd = (cwnd + 1.0).min(MAX_CWND);
                                } else {
                                    cwnd = (cwnd + 1.0 / cwnd.max(1.0)).min(MAX_CWND);
                                }
                            }
                        }
                    } else if ack_num == last_peer_ack
                        && !in_flight.is_empty()
                        && (is_explicit_ack || highest_sacked.is_some())
                    {
                        dup_ack_count += 1;
                        let in_flight_len = in_flight.len();
                        if let Some(head) = in_flight.get_mut(&ack_num) {
                            head.dup_ack_hits += 1;
                            // Fast Retransmit (3 dup-acks) OR Early Retransmit (small flight & later packet SACKed)
                            let early_retransmit = highest_sacked.is_some()
                                && in_flight_len <= 4
                                && now.duration_since(head.last_sent) >= Duration::from_millis(12);
                            if (dup_ack_count >= 3 || early_retransmit)
                                && now.duration_since(head.last_sent) >= Duration::from_millis(12)
                            {
                                let sack_now = build_sack_mask(next_recv_seq, &recv_ooo);
                                let pkt_bytes = encode_packet(PKT_DATA, head.seq, next_recv_seq, sack_now, &head.data);
                                let _ = socket.send_to(&pkt_bytes, peer_addr).await;
                                head.last_sent = now;
                                head.retransmits += 1;
                                window_retrans_pkts += 1;
                                window_sent_pkts += 1;

                                // Gentle 0.7x multiplicative decrease
                                ssthresh = (cwnd * 0.70).max(MIN_CWND);
                                cwnd = ssthresh;
                                dup_ack_count = 0;
                            }
                        }
                    }
                }
            }

            _ = tick.tick() => {
                let now = Instant::now();

                // Idle timeout check
                if now.duration_since(last_recv) >= Duration::from_millis(IDLE_TIMEOUT_MS) {
                    closed.store(true, Ordering::SeqCst);
                    break;
                }

                // Delayed ACK flush (max 8ms latency for single packets)
                if ack_pending {
                    let sack = build_sack_mask(next_recv_seq, &recv_ooo);
                    let ack_pkt = encode_packet(PKT_ACK, 0, next_recv_seq, sack, &[]);
                    let _ = socket.send_to(&ack_pkt, peer_addr).await;
                    ack_pending = false;
                    in_order_since_ack = 0;
                }

                // KeepAlive
                if now.duration_since(last_keepalive) >= Duration::from_millis(KEEPALIVE_INTERVAL_MS) {
                    let ka = encode_packet(PKT_KEEPALIVE, 0, next_recv_seq, 0, &[]);
                    let _ = socket.send_to(&ka, peer_addr).await;
                    last_keepalive = now;
                }

                // Update delivery-rate & loss telemetry every 400ms
                let win_elapsed = now.duration_since(window_start);
                if win_elapsed >= Duration::from_millis(400) {
                    let secs = win_elapsed.as_secs_f64().max(0.05);
                    if window_acked_bytes > 0 {
                        let sample_bps = ((window_acked_bytes as f64 * 8.0) / secs) as u32;
                        estimated_bw_bps = if estimated_bw_bps == 0 {
                            sample_bps
                        } else {
                            ((estimated_bw_bps as u64 * 60 + sample_bps as u64 * 40) / 100) as u32
                        };
                    }
                    if window_sent_pkts > 0 {
                        let inst_loss = (window_retrans_pkts as f32 / window_sent_pkts as f32).clamp(0.0, 1.0);
                        ewma_loss = ewma_loss * 0.65 + inst_loss * 0.35;
                    }
                    window_start = now;
                    window_acked_bytes = 0;
                    window_sent_pkts = 0;
                    window_retrans_pkts = 0;

                    let srtt_u32 = srtt_ms.round() as u32;
                    let qdelay = srtt_u32.saturating_sub(min_rtt_ms);
                    *telemetry_out.write() = TransportTelemetry {
                        estimated_rtt_ms: srtt_u32,
                        min_rtt_ms,
                        queuing_delay_ms: qdelay,
                        estimated_bandwidth_bps: estimated_bw_bps,
                        loss_rate: ewma_loss,
                        cwnd_packets: cwnd as f32,
                        fec_recovered_frames: total_fec_recovered,
                    };
                }

                // Refill pacing token bucket
                let dt_sec = now.duration_since(last_pace_refill).as_secs_f64().min(0.1);
                last_pace_refill = now;
                let srtt_sec = (srtt_ms.max(12.0)) / 1000.0;
                let cwnd_pkts_per_sec = (cwnd / srtt_sec) * 1.25;
                let bw_pkts_per_sec = if estimated_bw_bps > 0 {
                    ((estimated_bw_bps as f64 * 1.25) / 8.0) / (UDP_MAX_CHUNK_SIZE as f64)
                } else {
                    cwnd_pkts_per_sec
                };
                // Pacing floor 16 pkts/s (~150 kbps), ceiling 22000 pkts/s (~200 Mbps)
                let pacing_pkts_per_sec = cwnd_pkts_per_sec.max(bw_pkts_per_sec).clamp(16.0, 22_000.0);
                pacing_tokens = (pacing_tokens + pacing_pkts_per_sec * dt_sec).min(MAX_PACING_BURST_PKTS);

                // Retransmit RTO expired packets & Tail Loss Probe (TLP)
                // Do not fire premature 25ms TLP during cold start before the first RTT sample arrives.
                let tlp_threshold_ms = if srtt_ms > 0.0 {
                    ((srtt_ms * 2.0) as u64).clamp(25, rto_ms)
                } else {
                    rto_ms
                };
                let is_small_tail = in_flight.len() <= 2 && unsent_chunks.is_empty();
                let mut had_rto_timeout = false;

                let sack_now = build_sack_mask(next_recv_seq, &recv_ooo);
                for chunk in in_flight.values_mut() {
                    if chunk.sacked {
                        continue;
                    }
                    let elapsed_ms = now.duration_since(chunk.last_sent).as_millis() as u64;
                    let trigger_rto = elapsed_ms >= rto_ms;
                    let trigger_tlp = !trigger_rto && is_small_tail && chunk.retransmits == 0 && elapsed_ms >= tlp_threshold_ms;
                    if (trigger_rto || trigger_tlp) && pacing_tokens >= 1.0 {
                        let pkt_bytes = encode_packet(PKT_DATA, chunk.seq, next_recv_seq, sack_now, &chunk.data);
                        let _ = socket.send_to(&pkt_bytes, peer_addr).await;
                        chunk.last_sent = now;
                        chunk.retransmits += 1;
                        pacing_tokens -= 1.0;
                        window_retrans_pkts += 1;
                        window_sent_pkts += 1;
                        if trigger_rto {
                            had_rto_timeout = true;
                        }
                    }
                }
                if had_rto_timeout {
                    ssthresh = (cwnd * 0.60).max(MIN_CWND);
                    cwnd = MIN_CWND;
                    rto_ms = (rto_ms * 3 / 2).min(MAX_RTO_MS);
                }
            }
        }

        // Send zero-HoL media datagrams paced by token bucket (never blocked by PKT_DATA ARQ!)
        while !unsent_media.is_empty() && pacing_tokens >= 1.0 {
            let Some(pkt_bytes) = unsent_media.pop_front() else {
                break;
            };
            let pkt_len = pkt_bytes.len();
            if socket.send_to(&pkt_bytes, peer_addr).await.is_ok() {
                media_pending_bytes.fetch_sub(
                    pkt_len.min(media_pending_bytes.load(Ordering::Relaxed)),
                    Ordering::Relaxed,
                );
                avg_media_pkt_bytes = avg_media_pkt_bytes * 0.85 + (pkt_len as f64) * 0.15;
                pacing_tokens -= 1.0;
            } else {
                unsent_media.push_front(pkt_bytes);
                break;
            }
        }

        // Send new data chunks respecting cwnd AND pacing token bucket (eliminates bursts!)
        let now = Instant::now();
        let sack_now = build_sack_mask(next_recv_seq, &recv_ooo);
        while !unsent_chunks.is_empty()
            && (in_flight.len() as f64) < cwnd
            && pacing_tokens >= 1.0
        {
            let Some(data) = unsent_chunks.pop_front() else {
                break;
            };
            let seq = next_send_seq;
            let pkt_bytes = encode_packet(PKT_DATA, seq, next_recv_seq, sack_now, &data);
            if socket.send_to(&pkt_bytes, peer_addr).await.is_ok() {
                next_send_seq = next_nonzero_seq(seq);
                pacing_tokens -= 1.0;
                window_sent_pkts += 1;
                in_flight.insert(
                    seq,
                    InFlightChunk {
                        seq,
                        data,
                        first_sent: now,
                        last_sent: now,
                        retransmits: 0,
                        sacked: false,
                        dup_ack_hits: 0,
                    },
                );
            } else {
                unsent_chunks.push_front(data);
                break;
            }
        }
    }

    closed.store(true, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_ipv6_global_priority_sort() {
        let mut list = vec![
            parse_udp_endpoint("192.168.1.5:12345").unwrap(),
            parse_udp_endpoint("[fe80::1]:12345").unwrap(),
            parse_udp_endpoint("[2409:8a1e:1::1]:12345").unwrap(),
            parse_udp_endpoint("1.2.3.4:12345").unwrap(),
        ];
        sort_endpoints_ipv6_first(&mut list);
        assert_eq!(list[0], parse_udp_endpoint("[2409:8a1e:1::1]:12345").unwrap());
        assert_eq!(list[1], parse_udp_endpoint("[fe80::1]:12345").unwrap());
        assert!(list[2].is_ipv4());
        assert!(list[3].is_ipv4());
    }

    #[tokio::test]
    async fn loopback_hole_punch_and_reliable_stream_transfer() {
        let a = PreparedUdpSocket::bind(false).unwrap();
        let b = PreparedUdpSocket::bind(false).unwrap();
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), a.local_addr().port());
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), b.local_addr().port());

        let token = "test-session-token-123";
        let (res_a, res_b) = tokio::join!(
            a.punch_and_connect(token, vec![addr_b], Duration::from_secs(3)),
            b.punch_and_connect(token, vec![addr_a], Duration::from_secs(3))
        );
        let ch_a = res_a.expect("A punch failed");
        let ch_b = res_b.expect("B punch failed");

        let (mut rx_a, tx_a) = ch_a.split();
        let (mut rx_b, tx_b) = ch_b.split();

        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        tx_a.send_bytes(&payload).unwrap();

        let mut received = Vec::with_capacity(payload.len());
        tokio::time::timeout(Duration::from_secs(5), async {
            while received.len() < payload.len() {
                let chunk = rx_b.recv_chunk().await.expect("stream ended early");
                received.extend_from_slice(&chunk);
            }
        })
        .await
        .expect("timed out receiving UDP stream");

        assert_eq!(received, payload);

        // Reply in reverse direction
        tx_b.send_bytes(b"ACK-OK").unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), rx_a.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"ACK-OK");

        tx_a.close();
        tx_b.close();
    }

    #[tokio::test]
    async fn piggybacked_ack_in_data_packet_clears_in_flight() {
        let host_prepared = PreparedUdpSocket::bind(false).unwrap();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_prepared.local_addr().port());
        let peer_addr = peer_sock.local_addr().unwrap();
        let token = "piggyback-ack-test";
        let token_bytes = token.as_bytes();

        // Simulate an Android peer manually punching with raw UDP packets
        let peer_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let punch = encode_packet(PKT_PUNCH, 0, 0, 0, token_bytes);
            let punch_ack = encode_packet(PKT_PUNCH_ACK, 0, 0, 0, token_bytes);
            for _ in 0..5 {
                let _ = peer_sock.send_to(&punch, host_addr).await;
                let _ = peer_sock.send_to(&punch_ack, host_addr).await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Wait for host's first PKT_DATA (seq = 1)
            let got_seq = loop {
                let (n, _) = peer_sock.recv_from(&mut buf).await.unwrap();
                if let Some(pkt) = decode_packet(&buf[..n]) {
                    if pkt.pkt_type == PKT_DATA {
                        assert_eq!(pkt.payload, b"hello-from-host");
                        break pkt.seq;
                    }
                }
            };
            // Reply ONLY with a PKT_DATA piggybacking ack = got_seq + 1 (no standalone PKT_ACK!)
            let piggy = encode_packet(PKT_DATA, 1, got_seq + 1, 0, b"reply-with-piggy-ack");
            peer_sock.send_to(&piggy, host_addr).await.unwrap();
            peer_sock
        });

        let host_ch = host_prepared
            .punch_and_connect(token, vec![peer_addr], Duration::from_secs(3))
            .await
            .expect("host punch failed");
        let (mut host_rx, host_tx) = host_ch.split();

        host_tx.send_bytes(b"hello-from-host").unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), host_rx.recv_chunk())
            .await
            .expect("timed out waiting for peer reply")
            .expect("stream closed");
        assert_eq!(reply, b"reply-with-piggy-ack");

        // pending_bytes MUST drop to 0 strictly from the piggybacked ACK inside PKT_DATA!
        tokio::time::timeout(Duration::from_secs(1), async {
            while host_tx.pending_bytes() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("piggybacked ACK in PKT_DATA did not clear host in-flight pending_bytes");

        let _peer_sock = peer_task.await.unwrap();
        host_tx.close();
    }
}
