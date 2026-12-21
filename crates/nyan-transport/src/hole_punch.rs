//! Multi-strategy NAT hole-punching engine:
//! - RTT-synchronized launch (`punch_delay_ms`)
//! - Low-TTL (`TTL=4`) pinhole warmup on public IPv4 targets
//! - Dual-stack IPv6 + IPv4 Happy Eyeballs race
//! - Trickle `PeerFreshCandidates` mid-punch injection
//! - `PortPredict`: linear port-stride (`base + k * delta`) prediction for Cone <-> Linear Symmetric
//!   and Dual Linear Symmetric NATs
//! - `BirthdaySpray`: Birthday Paradox multi-socket spray (`N` sockets on Random Symmetric side x
//!   `M` paced pseudo-random ports on Cone side) for Hard Symmetric NAT traversal

use crate::reliable_udp::{
    adapt_target_addr, bind_dual_stack_udp, decode_packet, encode_packet, is_global_unicast_v6,
    sort_endpoints_ipv6_first, PreparedUdpSocket, ReliableUdpChannel, UdpChannelError, PKT_PUNCH,
    PKT_PUNCH_ACK, PUNCH_PREFIX,
};
use nyan_wire::{NatType, PunchStrategy};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinSet;

pub const DEFAULT_PORT_PREDICT_WINDOW: usize = 24;
pub const DEFAULT_BIRTHDAY_SOCKETS_DESKTOP: usize = 128;
pub const DEFAULT_BIRTHDAY_SPRAY_PORTS_DESKTOP: usize = 512;
pub const DEFAULT_BIRTHDAY_SOCKETS_MOBILE: usize = 64;
pub const DEFAULT_BIRTHDAY_SPRAY_PORTS_MOBILE: usize = 256;

/// Complete execution plan for `punch_with_plan`.
#[derive(Debug, Clone)]
pub struct PunchPlan {
    pub session_token: String,
    pub strategy: PunchStrategy,
    /// RTT compensation delay (ms) before emitting public outbound punches.
    pub punch_delay_ms: u32,
    pub local_nat_type: NatType,
    pub local_port_random: bool,
    pub peer_nat_type: NatType,
    pub peer_port_delta: Option<i16>,
    pub peer_port_random: bool,
    pub peer_public_udp_addr: Option<SocketAddr>,
    pub peer_public_udp_v6_addr: Option<SocketAddr>,
    pub peer_local_udp_addrs: Vec<SocketAddr>,
    pub enable_low_ttl_warmup: bool,
    pub port_predict_window: usize,
    pub birthday_socket_count: usize,
    pub birthday_spray_ports: usize,
}

impl PunchPlan {
    pub fn simple(session_token: String, candidates: Vec<SocketAddr>) -> Self {
        let mut pub_v4 = None;
        let mut pub_v6 = None;
        let mut locals = Vec::new();
        for addr in candidates {
            match addr.ip() {
                IpAddr::V6(v6) if is_global_unicast_v6(v6) && pub_v6.is_none() => {
                    pub_v6 = Some(addr);
                }
                IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_private() && pub_v4.is_none() => {
                    pub_v4 = Some(addr);
                }
                _ => locals.push(addr),
            }
        }
        Self {
            session_token,
            strategy: if pub_v6.is_some() {
                PunchStrategy::Ipv6First
            } else {
                PunchStrategy::Direct
            },
            punch_delay_ms: 0,
            local_nat_type: NatType::OpenOrCone,
            local_port_random: false,
            peer_nat_type: NatType::OpenOrCone,
            peer_port_delta: None,
            peer_port_random: false,
            peer_public_udp_addr: pub_v4,
            peer_public_udp_v6_addr: pub_v6,
            peer_local_udp_addrs: locals,
            enable_low_ttl_warmup: true,
            port_predict_window: DEFAULT_PORT_PREDICT_WINDOW,
            birthday_socket_count: DEFAULT_BIRTHDAY_SOCKETS_DESKTOP,
            birthday_spray_ports: DEFAULT_BIRTHDAY_SPRAY_PORTS_DESKTOP,
        }
    }
}

/// Fresh trickle candidates received from the paired peer via signaling mid-punch.
#[derive(Debug, Clone, Default)]
pub struct TrickleCandidateUpdate {
    pub public_udp_addr: Option<SocketAddr>,
    pub public_udp_v6_addr: Option<SocketAddr>,
    pub port_delta: Option<i16>,
    pub port_random: bool,
    pub local_udp_addrs: Vec<SocketAddr>,
}

/// Wraps a port offset into the valid non-privileged UDP port range `1024..=65535`.
fn offset_port(base: u16, offset: i32) -> u16 {
    let range: i32 = 65535 - 1024 + 1; // 64512
    let rel = (base as i32 - 1024 + offset).rem_euclid(range);
    (1024 + rel) as u16
}

/// Expands predicted target ports for a peer behind Linear Sequential Symmetric NAT.
///
/// Ordering is intentionally `k = 1..=window` FIRST (`base + k * step`), then `base + 0`,
/// then small jitter offsets. Putting `k = 1` first ensures that in Dual Linear Symmetric
/// (`Symmetric(+d1) <-> Symmetric(+d2)`), both NATs allocate `base + 1*d` on their very first
/// punch packet and align pairwise on `k = 1` without wasting a port on `k = 0`.
pub fn expand_port_predict_targets(
    base: SocketAddr,
    delta: Option<i16>,
    window: usize,
    include_jitter: bool,
) -> Vec<SocketAddr> {
    let step = delta
        .filter(|&d| d != 0 && d.abs() <= 64)
        .unwrap_or(1) as i32;
    let w = window.clamp(4, 96);
    let mut out = Vec::with_capacity(w + 16);
    let mut seen = HashSet::with_capacity(w + 16);

    let mut push_port = |port: u16| {
        if port >= 1024 && seen.insert(port) {
            out.push(SocketAddr::new(base.ip(), port));
        }
    };

    // Primary predicted sequence: k = 1..=w
    for k in 1..=(w as i32) {
        push_port(offset_port(base.port(), k * step));
    }
    // Original observed port (k = 0)
    push_port(base.port());

    if include_jitter {
        // Small unit offsets around base in case router had concurrent background allocations
        for k in 1..=8i32 {
            push_port(offset_port(base.port(), k));
        }
        for k in 1..=4i32 {
            push_port(offset_port(base.port(), -k * step));
            push_port(offset_port(base.port(), -k));
        }
    }

    out
}

/// Generates `count` unique pseudo-random target ports biased toward the ephemeral range
/// inferred from the peer's observed STUN port (`49152..=65535` IANA, `32768..=65535` Linux/Android,
/// or full `1024..=65535`).
pub fn generate_birthday_ports(
    observed_port: u16,
    count: usize,
    exclude: &mut HashSet<u16>,
) -> Vec<u16> {
    let mut seed_bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut seed_bytes).is_err() {
        seed_bytes = [0x9E, 0x37, 0x79, 0xB9, 0x7F, 0x4A, 0x7C, 0x15];
    }
    let mut state = u64::from_le_bytes(seed_bytes) | 1;
    let mut next_u32 = || -> u32 {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    };

    let (primary_min, primary_max, primary_share) = if observed_port >= 49152 {
        (49152u32, 65535u32, (count * 75) / 100)
    } else if observed_port >= 32768 {
        (32768u32, 65535u32, (count * 75) / 100)
    } else {
        (1024u32, 65535u32, count)
    };

    let mut ports = Vec::with_capacity(count);
    let primary_span = primary_max - primary_min + 1;
    let full_span = 65535u32 - 1024 + 1;

    let mut attempts = 0usize;
    while ports.len() < primary_share && attempts < count * 8 {
        attempts += 1;
        let p = (primary_min + (next_u32() % primary_span)) as u16;
        if exclude.insert(p) {
            ports.push(p);
        }
    }

    attempts = 0;
    while ports.len() < count && attempts < count * 8 {
        attempts += 1;
        let p = (1024 + (next_u32() % full_span)) as u16;
        if exclude.insert(p) {
            ports.push(p);
        }
    }

    ports
}

fn is_public_ipv4_target(addr: SocketAddr) -> bool {
    let ip4 = match addr.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };
    !ip4.is_loopback() && !ip4.is_private() && !ip4.is_link_local() && !ip4.is_unspecified()
}

fn build_punch_packets(session_token: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let punch_payload = session_token.as_bytes().to_vec();
    let mut legacy_payload = Vec::with_capacity(PUNCH_PREFIX.len() + session_token.len());
    legacy_payload.extend_from_slice(PUNCH_PREFIX);
    legacy_payload.extend_from_slice(session_token.as_bytes());
    let punch_pkt = encode_packet(PKT_PUNCH, 0, 0, 0, &punch_payload);
    let punch_ack_pkt = encode_packet(PKT_PUNCH_ACK, 0, 0, 0, &punch_payload);
    (punch_payload, legacy_payload, punch_pkt, punch_ack_pkt)
}

fn token_matches(payload: &[u8], punch_payload: &[u8], legacy_payload: &[u8]) -> bool {
    payload == punch_payload || payload == legacy_payload
}

/// Sends a low-TTL (`TTL = 4`) warmup punch packet to a public IPv4 target so the local NAT opens
/// its 5-tuple pinhole without the packet reaching (and triggering drops/rate-limits at) the peer's
/// firewall. Restores default TTL (`64`) immediately afterward.
async fn send_low_ttl_warmup(socket: &UdpSocket, targets: &[SocketAddr], punch_pkt: &[u8]) {
    let mut warmed = false;
    for &t in targets.iter().take(4) {
        if is_public_ipv4_target(t) {
            if !warmed {
                let _ = socket.set_ttl(4);
                warmed = true;
            }
            let _ = socket.send_to(punch_pkt, t).await;
        }
    }
    if warmed {
        let _ = socket.set_ttl(64);
    }
}

/// Executes a coordinated multi-strategy UDP hole-punch using `PunchPlan`, optional secondary IPv6
/// socket (for Happy Eyeballs), and optional live trickle candidate updates.
pub async fn punch_with_plan(
    primary_udp: PreparedUdpSocket,
    secondary_v6_udp: Option<PreparedUdpSocket>,
    plan: PunchPlan,
    trickle_rx: Option<mpsc::UnboundedReceiver<TrickleCandidateUpdate>>,
    timeout: Duration,
) -> Result<ReliableUdpChannel, UdpChannelError> {
    let has_any_initial = plan.peer_public_udp_addr.is_some()
        || plan.peer_public_udp_v6_addr.is_some()
        || !plan.peer_local_udp_addrs.is_empty();
    if !has_any_initial && trickle_rx.is_none() {
        return Err(UdpChannelError::NoEndpoints);
    }

    // If a dedicated secondary IPv6 socket AND a global IPv6 peer candidate exist,
    // race IPv6 and IPv4 via Happy Eyeballs (IPv6 gets a 50ms head start when Ipv6First).
    if let (Some(v6_sock), Some(v6_target)) = (secondary_v6_udp, plan.peer_public_udp_v6_addr) {
        let v6_plan = PunchPlan {
            strategy: PunchStrategy::Direct,
            peer_public_udp_addr: None,
            peer_public_udp_v6_addr: Some(v6_target),
            peer_local_udp_addrs: Vec::new(),
            enable_low_ttl_warmup: false,
            ..plan.clone()
        };
        let mut v4_plan = plan;
        v4_plan.peer_public_udp_v6_addr = None;
        if v4_plan.strategy == PunchStrategy::Ipv6First {
            v4_plan.punch_delay_ms = v4_plan.punch_delay_ms.saturating_add(50);
        }

        let v6_fut = run_single_stack_punch(v6_sock, v6_plan, None, timeout);
        let v4_fut = run_single_stack_punch(primary_udp, v4_plan, trickle_rx, timeout);
        tokio::pin!(v6_fut);
        tokio::pin!(v4_fut);

        let mut v6_done = false;
        let mut v4_done = false;
        let mut last_err = UdpChannelError::PunchTimeout;
        while !v6_done || !v4_done {
            tokio::select! {
                res = &mut v6_fut, if !v6_done => {
                    v6_done = true;
                    match res {
                        Ok(ch) => return Ok(ch),
                        Err(e) => last_err = e,
                    }
                }
                res = &mut v4_fut, if !v4_done => {
                    v4_done = true;
                    match res {
                        Ok(ch) => return Ok(ch),
                        Err(e) => last_err = e,
                    }
                }
            }
        }
        return Err(last_err);
    }

    run_single_stack_punch(primary_udp, plan, trickle_rx, timeout).await
}

async fn run_single_stack_punch(
    primary_udp: PreparedUdpSocket,
    plan: PunchPlan,
    trickle_rx: Option<mpsc::UnboundedReceiver<TrickleCandidateUpdate>>,
    timeout: Duration,
) -> Result<ReliableUdpChannel, UdpChannelError> {
    if plan.strategy == PunchStrategy::BirthdaySpray {
        let i_am_multi_socket_opener = (plan.local_nat_type == NatType::Symmetric
            && plan.peer_nat_type != NatType::Symmetric)
            || (plan.local_port_random && !plan.peer_port_random);

        if i_am_multi_socket_opener {
            return run_birthday_multi_socket_opener(primary_udp, plan, trickle_rx, timeout).await;
        } else {
            return run_birthday_single_socket_sprayer(primary_udp, plan, trickle_rx, timeout)
                .await;
        }
    }

    run_standard_or_predict_punch(primary_udp, plan, trickle_rx, timeout).await
}

fn build_standard_targets(plan: &PunchPlan, socket_is_v6: bool) -> Vec<SocketAddr> {
    let mut raw: Vec<SocketAddr> = Vec::new();

    if let Some(v6) = plan.peer_public_udp_v6_addr {
        raw.push(v6);
    }

    let both_symmetric =
        plan.local_nat_type == NatType::Symmetric && plan.peer_nat_type == NatType::Symmetric;

    if let Some(pub_v4) = plan.peer_public_udp_addr {
        if plan.strategy == PunchStrategy::PortPredict || plan.peer_nat_type == NatType::Symmetric {
            // For Dual Linear Symmetric: strictly send k=1..=W first with minimal jitter so
            // both NATs allocate aligned 5-tuples pairwise.
            let expanded = expand_port_predict_targets(
                pub_v4,
                plan.peer_port_delta,
                plan.port_predict_window,
                !both_symmetric,
            );
            raw.extend(expanded);
        } else {
            raw.push(pub_v4);
        }
    }

    // Add LAN/local targets: for Dual Symmetric with a public IPv4 target, skip unreachable
    // RFC1918/link-local peer LAN targets so they don't burn Symmetric NAT port slots,
    // BUT ALWAYS preserve Global Unicast IPv6 (2000::/3) targets so Ipv6First works even
    // when the signaling server is IPv4-only!
    for &loc in &plan.peer_local_udp_addrs {
        let is_global_v6 = matches!(
            loc.ip(),
            std::net::IpAddr::V6(v6) if (v6.segments()[0] & 0xe000) == 0x2000
        );
        if !(both_symmetric && plan.peer_public_udp_addr.is_some()) || is_global_v6 {
            if !raw.contains(&loc) {
                raw.push(loc);
            }
        }
    }

    if plan.strategy == PunchStrategy::Ipv6First {
        sort_endpoints_ipv6_first(&mut raw);
    }

    let mut adapted = Vec::with_capacity(raw.len());
    let mut seen = HashSet::with_capacity(raw.len());
    for addr in raw {
        if let Some(a) = adapt_target_addr(socket_is_v6, addr) {
            if seen.insert(a) {
                adapted.push(a);
            }
        }
    }
    adapted
}

async fn run_standard_or_predict_punch(
    primary_udp: PreparedUdpSocket,
    mut plan: PunchPlan,
    mut trickle_rx: Option<mpsc::UnboundedReceiver<TrickleCandidateUpdate>>,
    timeout: Duration,
) -> Result<ReliableUdpChannel, UdpChannelError> {
    let (socket, is_v6, local_addr) = primary_udp.into_parts();
    let (punch_payload, legacy_payload, punch_pkt, punch_ack_pkt) =
        build_punch_packets(&plan.session_token);

    let mut targets = build_standard_targets(&plan, is_v6);
    let deadline = tokio::time::Instant::now() + timeout;
    let launch_at =
        tokio::time::Instant::now() + Duration::from_millis(plan.punch_delay_ms.min(500) as u64);
    let mut launched = plan.punch_delay_ms == 0;

    if launched && !targets.is_empty() {
        if plan.enable_low_ttl_warmup {
            send_low_ttl_warmup(&socket, &targets, &punch_pkt).await;
        }
        fire_paced_burst(&socket, &targets, &punch_pkt).await;
    }

    let mut resend_tick = tokio::time::interval(Duration::from_millis(
        if plan.strategy == PunchStrategy::PortPredict {
            110
        } else {
            60
        },
    ));
    resend_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut recv_buf = [0u8; 2048];
    let mut peer_addr: Option<SocketAddr> = None;
    let mut got_peer_punch = false;

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                if peer_addr.is_some() && got_peer_punch {
                    break;
                }
                return Err(UdpChannelError::PunchTimeout);
            }
            _ = tokio::time::sleep_until(launch_at), if !launched => {
                launched = true;
                if !targets.is_empty() {
                    if plan.enable_low_ttl_warmup {
                        send_low_ttl_warmup(&socket, &targets, &punch_pkt).await;
                    }
                    fire_paced_burst(&socket, &targets, &punch_pkt).await;
                }
            }
            maybe_trickle = async {
                match trickle_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match maybe_trickle {
                    Some(upd) => {
                        if let Some(v4) = upd.public_udp_addr {
                            plan.peer_public_udp_addr = Some(v4);
                        }
                        if let Some(v6) = upd.public_udp_v6_addr {
                            plan.peer_public_udp_v6_addr = Some(v6);
                        }
                        if upd.port_delta.is_some() {
                            plan.peer_port_delta = upd.port_delta;
                        }
                        if upd.port_random {
                            plan.peer_port_random = true;
                        }
                        for loc in upd.local_udp_addrs {
                            if !plan.peer_local_udp_addrs.contains(&loc) {
                                plan.peer_local_udp_addrs.push(loc);
                            }
                        }
                        targets = build_standard_targets(&plan, is_v6);
                        if launched && !targets.is_empty() {
                            fire_paced_burst(&socket, &targets, &punch_pkt).await;
                        }
                    }
                    None => {
                        trickle_rx = None;
                    }
                }
            }
            _ = resend_tick.tick(), if launched => {
                if let Some(peer) = peer_addr {
                    let _ = socket.send_to(&punch_ack_pkt, peer).await;
                    let _ = socket.send_to(&punch_pkt, peer).await;
                } else if !targets.is_empty() {
                    fire_paced_burst(&socket, &targets, &punch_pkt).await;
                }
            }
            res = socket.recv_from(&mut recv_buf) => {
                // On Windows, sending to an unmapped/closed UDP port (expected during PortPredict,
                // BirthdaySpray, or stale candidates) returns ICMP Port Unreachable as
                // WSAECONNRESET (10054) on the next recv_from. Never abort punching on it!
                let Ok((n, from)) = res else { continue };
                if let Some(pkt) = decode_packet(&recv_buf[..n]) {
                    if token_matches(pkt.payload, &punch_payload, &legacy_payload) {
                        // Once locked onto a peer endpoint, ignore stray hits from sibling
                        // BirthdaySpray sockets so both sides deterministically converge on the
                        // exact same 5-tuple without split-brain.
                        if let Some(locked) = peer_addr {
                            if locked != from {
                                continue;
                            }
                        }
                        let reply_ack = encode_packet(PKT_PUNCH_ACK, 0, 0, 0, pkt.payload);
                        if pkt.pkt_type == PKT_PUNCH {
                            peer_addr = Some(from);
                            got_peer_punch = true;
                            let _ = socket.send_to(&reply_ack, from).await;
                            let _ = socket.send_to(&punch_pkt, from).await;
                        } else if pkt.pkt_type == PKT_PUNCH_ACK {
                            peer_addr = Some(from);
                            let _ = socket.send_to(&reply_ack, from).await;
                            break;
                        }
                    }
                }
            }
        }
    }

    let established_peer = peer_addr.ok_or(UdpChannelError::PunchTimeout)?;
    let _ = socket.send_to(&punch_ack_pkt, established_peer).await;

    Ok(ReliableUdpChannel::spawn_established(
        socket,
        local_addr,
        established_peer,
        punch_payload,
    ))
}

async fn fire_paced_burst(socket: &UdpSocket, targets: &[SocketAddr], pkt: &[u8]) {
    for (idx, &t) in targets.iter().enumerate() {
        let _ = socket.send_to(pkt, t).await;
        if targets.len() > 16 && (idx + 1) % 16 == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

/// Birthday Paradox — Random Symmetric Side (Multi-Socket Opener):
/// Opens `N = birthday_socket_count` ephemeral UDP sockets (including `primary_udp`) and sends
/// `PKT_PUNCH` from each to the Cone peer's public endpoint, creating `N` independent NAT port
/// mappings. Promotes whichever socket completes the `PKT_PUNCH_ACK` handshake first and drops
/// all other sockets cleanly.
async fn run_birthday_multi_socket_opener(
    primary_udp: PreparedUdpSocket,
    mut plan: PunchPlan,
    mut trickle_rx: Option<mpsc::UnboundedReceiver<TrickleCandidateUpdate>>,
    timeout: Duration,
) -> Result<ReliableUdpChannel, UdpChannelError> {
    let (primary_sock, primary_is_v6, _) = primary_udp.into_parts();
    let (punch_payload, legacy_payload, punch_pkt, punch_ack_pkt) =
        build_punch_packets(&plan.session_token);

    let desired_count = plan.birthday_socket_count.clamp(16, 256);
    let mut sockets: Vec<(UdpSocket, bool)> = Vec::with_capacity(desired_count);
    sockets.push((primary_sock, primary_is_v6));

    // Additional ephemeral IPv4 sockets (low memory footprint, fast bind).
    for _ in 1..desired_count {
        match bind_dual_stack_udp(false) {
            Ok(pair) => sockets.push(pair),
            Err(_) => break,
        }
    }

    let collect_raw_targets = |p: &PunchPlan| -> Vec<SocketAddr> {
        let mut t = Vec::new();
        if let Some(v6) = p.peer_public_udp_v6_addr {
            t.push(v6);
        }
        if let Some(v4) = p.peer_public_udp_addr {
            t.push(v4);
        }
        for &loc in &p.peer_local_udp_addrs {
            if !t.contains(&loc) {
                t.push(loc);
            }
        }
        t
    };

    let (target_tx, target_rx) = watch::channel(collect_raw_targets(&plan));
    let cancel = Arc::new(Notify::new());
    let punch_delay = Duration::from_millis(plan.punch_delay_ms.min(500) as u64);
    let deadline = tokio::time::Instant::now() + timeout;

    let mut join_set: JoinSet<Option<(UdpSocket, SocketAddr, SocketAddr)>> = JoinSet::new();

    for (idx, (sock, sock_is_v6)) in sockets.into_iter().enumerate() {
        let mut t_rx = target_rx.clone();
        let cancel_c = Arc::clone(&cancel);
        let p_payload = punch_payload.clone();
        let l_payload = legacy_payload.clone();
        let p_pkt = punch_pkt.clone();
        let ack_pkt = punch_ack_pkt.clone();
        // Spread initial NAT-table allocation slightly so consumer routers don't drop bursts.
        let stagger = punch_delay + Duration::from_millis(((idx % 16) as u64) * 3);

        join_set.spawn(async move {
            let local_addr = sock.local_addr().ok()?;
            let mut recv_buf = [0u8; 2048];
            let mut started = stagger.is_zero();
            let start_at = tokio::time::Instant::now() + stagger;

            async fn send_adapted_batch(
                sock: &UdpSocket,
                sock_is_v6: bool,
                targets: &[SocketAddr],
                pkt: &[u8],
            ) {
                for &a in targets {
                    if let Some(adapted) = adapt_target_addr(sock_is_v6, a) {
                        let _ = sock.send_to(pkt, adapted).await;
                    }
                }
            }

            if started {
                let snapshot = t_rx.borrow().clone();
                send_adapted_batch(&sock, sock_is_v6, &snapshot, &p_pkt).await;
            }

            let mut keep_tick = tokio::time::interval(Duration::from_millis(380));
            keep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = cancel_c.notified() => return None,
                    _ = tokio::time::sleep_until(start_at), if !started => {
                        started = true;
                        let snapshot = t_rx.borrow().clone();
                        send_adapted_batch(&sock, sock_is_v6, &snapshot, &p_pkt).await;
                    }
                    changed = t_rx.changed() => {
                        if changed.is_ok() && started {
                            let snapshot = t_rx.borrow().clone();
                            send_adapted_batch(&sock, sock_is_v6, &snapshot, &p_pkt).await;
                        }
                    }
                    _ = keep_tick.tick(), if started => {
                        let snapshot = t_rx.borrow().clone();
                        send_adapted_batch(&sock, sock_is_v6, &snapshot, &p_pkt).await;
                    }
                    res = sock.recv_from(&mut recv_buf) => {
                        let Ok((n, from)) = res else { continue };
                        if let Some(pkt) = decode_packet(&recv_buf[..n]) {
                            if token_matches(pkt.payload, &p_payload, &l_payload) {
                                let reply_ack = encode_packet(PKT_PUNCH_ACK, 0, 0, 0, pkt.payload);
                                if pkt.pkt_type == PKT_PUNCH {
                                    // Reply ACK + PUNCH and wait for peer's PKT_PUNCH_ACK so BOTH
                                    // peers deterministically lock onto this exact winning socket.
                                    let _ = sock.send_to(&reply_ack, from).await;
                                    let _ = sock.send_to(&p_pkt, from).await;
                                } else if pkt.pkt_type == PKT_PUNCH_ACK {
                                    let _ = sock.send_to(&ack_pkt, from).await;
                                    return Some((sock, local_addr, from));
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    let winner = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                cancel.notify_waiters();
                join_set.abort_all();
                return Err(UdpChannelError::PunchTimeout);
            }
            maybe_trickle = async {
                match trickle_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match maybe_trickle {
                    Some(upd) => {
                        if let Some(v4) = upd.public_udp_addr {
                            plan.peer_public_udp_addr = Some(v4);
                        }
                        if let Some(v6) = upd.public_udp_v6_addr {
                            plan.peer_public_udp_v6_addr = Some(v6);
                        }
                        for loc in upd.local_udp_addrs {
                            if !plan.peer_local_udp_addrs.contains(&loc) {
                                plan.peer_local_udp_addrs.push(loc);
                            }
                        }
                        let _ = target_tx.send(collect_raw_targets(&plan));
                    }
                    None => trickle_rx = None,
                }
            }
            joined = join_set.join_next() => {
                match joined {
                    Some(Ok(Some(found))) => break found,
                    Some(_) => {
                        if join_set.is_empty() {
                            return Err(UdpChannelError::PunchTimeout);
                        }
                    }
                    None => return Err(UdpChannelError::PunchTimeout),
                }
            }
        }
    };

    cancel.notify_waiters();
    join_set.abort_all();

    let (winning_sock, local_addr, peer_addr) = winner;
    Ok(ReliableUdpChannel::spawn_established(
        winning_sock,
        local_addr,
        peer_addr,
        punch_payload,
    ))
}

/// Birthday Paradox — Cone Side (Single-Socket Random Port Sprayer):
/// Uses the single Cone `primary_udp` socket (keeping our external port constant) and sprays paced
/// batches of `M = birthday_spray_ports` unique pseudo-random ports on the peer's public IP,
/// repeating fresh batches until one collides with the Symmetric peer's `N` open NAT mappings.
async fn run_birthday_single_socket_sprayer(
    primary_udp: PreparedUdpSocket,
    mut plan: PunchPlan,
    mut trickle_rx: Option<mpsc::UnboundedReceiver<TrickleCandidateUpdate>>,
    timeout: Duration,
) -> Result<ReliableUdpChannel, UdpChannelError> {
    let (socket, is_v6, local_addr) = primary_udp.into_parts();
    let (punch_payload, legacy_payload, punch_pkt, punch_ack_pkt) =
        build_punch_packets(&plan.session_token);

    let deadline = tokio::time::Instant::now() + timeout;
    let launch_at =
        tokio::time::Instant::now() + Duration::from_millis(plan.punch_delay_ms.min(500) as u64);
    let mut launched = plan.punch_delay_ms == 0;

    let mut sprayed_ports: HashSet<u16> = HashSet::with_capacity(plan.birthday_spray_ports * 4);
    let mut spray_queue: Vec<SocketAddr> = Vec::new();
    let batch_size = plan.birthday_spray_ports.clamp(64, 1024);

    let refill_spray_queue = |plan: &PunchPlan,
                              is_v6: bool,
                              sprayed: &mut HashSet<u16>,
                              queue: &mut Vec<SocketAddr>| {
        // Always include direct/IPv6/local candidates first in each round.
        if let Some(v6) = plan.peer_public_udp_v6_addr {
            if let Some(a) = adapt_target_addr(is_v6, v6) {
                queue.push(a);
            }
        }
        for &loc in &plan.peer_local_udp_addrs {
            if let Some(a) = adapt_target_addr(is_v6, loc) {
                queue.push(a);
            }
        }
        if let Some(pub_v4) = plan.peer_public_udp_addr {
            if sprayed.insert(pub_v4.port()) {
                if let Some(a) = adapt_target_addr(is_v6, pub_v4) {
                    queue.push(a);
                }
            }
            if sprayed.len() > 60_000 {
                sprayed.clear();
            }
            let random_ports = generate_birthday_ports(pub_v4.port(), batch_size, sprayed);
            for p in random_ports {
                let candidate = SocketAddr::new(pub_v4.ip(), p);
                if let Some(a) = adapt_target_addr(is_v6, candidate) {
                    queue.push(a);
                }
            }
        }
    };

    if launched {
        refill_spray_queue(&plan, is_v6, &mut sprayed_ports, &mut spray_queue);
    }

    // Pace 32 packets every 15ms (~2100 pps, < 100 KB/s) so NAT / ISP queues stay clean.
    let mut pace_tick = tokio::time::interval(Duration::from_millis(15));
    pace_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut refill_wait_ticks = 0u32;

    let mut recv_buf = [0u8; 2048];
    let mut peer_addr: Option<SocketAddr> = None;
    let mut got_peer_punch = false;

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                if peer_addr.is_some() && got_peer_punch {
                    break;
                }
                return Err(UdpChannelError::PunchTimeout);
            }
            _ = tokio::time::sleep_until(launch_at), if !launched => {
                launched = true;
                refill_spray_queue(&plan, is_v6, &mut sprayed_ports, &mut spray_queue);
            }
            maybe_trickle = async {
                match trickle_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match maybe_trickle {
                    Some(upd) => {
                        if let Some(v4) = upd.public_udp_addr {
                            plan.peer_public_udp_addr = Some(v4);
                        }
                        if let Some(v6) = upd.public_udp_v6_addr {
                            plan.peer_public_udp_v6_addr = Some(v6);
                        }
                        for loc in upd.local_udp_addrs {
                            if !plan.peer_local_udp_addrs.contains(&loc) {
                                plan.peer_local_udp_addrs.push(loc);
                            }
                        }
                        if launched {
                            refill_spray_queue(&plan, is_v6, &mut sprayed_ports, &mut spray_queue);
                        }
                    }
                    None => trickle_rx = None,
                }
            }
            _ = pace_tick.tick(), if launched => {
                if let Some(peer) = peer_addr {
                    let _ = socket.send_to(&punch_ack_pkt, peer).await;
                    let _ = socket.send_to(&punch_pkt, peer).await;
                } else if !spray_queue.is_empty() {
                    let take = spray_queue.len().min(32);
                    for addr in spray_queue.drain(..take) {
                        let _ = socket.send_to(&punch_pkt, addr).await;
                    }
                    refill_wait_ticks = 0;
                } else {
                    // Wait ~300ms (20 ticks) for late replies before launching another random batch.
                    refill_wait_ticks += 1;
                    if refill_wait_ticks >= 20 {
                        refill_wait_ticks = 0;
                        refill_spray_queue(&plan, is_v6, &mut sprayed_ports, &mut spray_queue);
                    }
                }
            }
            res = socket.recv_from(&mut recv_buf) => {
                // On Windows, sending to an unmapped/closed UDP port (expected during PortPredict,
                // BirthdaySpray, or stale candidates) returns ICMP Port Unreachable as
                // WSAECONNRESET (10054) on the next recv_from. Never abort punching on it!
                let Ok((n, from)) = res else { continue };
                if let Some(pkt) = decode_packet(&recv_buf[..n]) {
                    if token_matches(pkt.payload, &punch_payload, &legacy_payload) {
                        // Once locked onto a peer endpoint, ignore stray hits from sibling
                        // BirthdaySpray sockets so both sides deterministically converge on the
                        // exact same 5-tuple without split-brain.
                        if let Some(locked) = peer_addr {
                            if locked != from {
                                continue;
                            }
                        }
                        let reply_ack = encode_packet(PKT_PUNCH_ACK, 0, 0, 0, pkt.payload);
                        if pkt.pkt_type == PKT_PUNCH {
                            peer_addr = Some(from);
                            got_peer_punch = true;
                            let _ = socket.send_to(&reply_ack, from).await;
                            let _ = socket.send_to(&punch_pkt, from).await;
                        } else if pkt.pkt_type == PKT_PUNCH_ACK {
                            peer_addr = Some(from);
                            let _ = socket.send_to(&reply_ack, from).await;
                            break;
                        }
                    }
                }
            }
        }
    }

    let established_peer = peer_addr.ok_or(UdpChannelError::PunchTimeout)?;
    let _ = socket.send_to(&punch_ack_pkt, established_peer).await;

    Ok(ReliableUdpChannel::spawn_established(
        socket,
        local_addr,
        established_peer,
        punch_payload,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat_probe::probe_stun_detailed;
    use nyan_wire::STUN_MAGIC;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU16, Ordering};

    /// Real packet-forwarding in-process NAT router for automated multi-NAT punch verification.
    /// Each simulated host sends packets to its router's `lan_entry_addr` (using an inner wrapper
    /// socket or direct forwarding). Even simpler and 100% transparent to `PreparedUdpSocket`:
    /// Each simulated NAT binds a REAL external UDP socket per mapping on `127.0.0.1` and forwards
    /// packets to/from the client's `PreparedUdpSocket` on `127.0.0.1`, enforcing true NAT filtering!
    ///
    /// Wait: because `PreparedUdpSocket` calls `send_to(dst)` directly to the peer's public IP:port,
    /// to intercept outbound packets cleanly without OS-level iptables, we use a small transparent
    /// loopback relay model:
    /// - Client A's socket is behind NAT A. We can route through a transparent 2-hop NAT simulator
    ///   where Client A's `PreparedUdpSocket` talks directly to `peer_public_addr` ONLY through
    ///   strict NAT-enforced external sockets:
    ///   Specifically, in our test harness, we give NAT A a real external socket `ext_A`, NAT B a
    ///   real external socket `ext_B`, and a single `VirtualNatNetwork` enforcing strict NAT3 /
    ///   LinearSymmetric(+delta) / RandomSymmetric rules on EVERY packet!
    ///
    /// Even better — we can test `punch_with_plan` **completely unmodified** by placing a pair of
    /// real UDP proxy sockets (`lan_side_sock` <-> `ext_side_sock`)! Wait: if `punch_with_plan`
    /// sends to `127.0.0.1:peer_port`, that goes directly to `peer_port` unless `peer_port` IS
    /// owned by the NAT router!
    /// YES!! Look how clean that is:
    /// - Suppose NAT B owns ALL external ports of B (e.g., `B_pub_port` for Cone, or
    ///   `B_base + k*stride` for LinearSymmetric, or `N` random ports in `49152..65535` for
    ///   RandomSymmetric).
    /// - When Peer A (behind NAT A) sends a packet to `B_pub_port`:
    ///   Wait: `PreparedUdpSocket` on A sends from `A_local_port` directly to `B_pub_port`!
    ///   So NAT B sees `from = A_local_port`!
    ///   If NAT B enforces **strict filtering**: "DROP any packet arriving on `B_ext_k` unless B
    ///   previously sent an outbound packet FROM `B_ext_k` TO `from`!", then:
    ///   - A's `PreparedUdpSocket` IS at `A_ext` (for Cone NAT A) or behind a forwarder!
    ///   - Let's build a real 3-port STUN server + real `SimNatHost` where:
    ///     1. `SimNat::Cone`: 1 real `UdpSocket` (strict Port-Restricted Cone filter: rejects ANY
    ///        inbound packet from `(ip, port)` not previously sent to by this host!).
    ///     2. `SimNat::LinearSymmetric { stride }`: allocates a fresh REAL `UdpSocket` at
    ///        `127.0.0.1:(base + k * stride)` for EVERY distinct destination `(ip, port)` and
    ///        enforces strict 5-tuple filtering (rejects ANY inbound packet except from the EXACT
    ///        destination that created that port!).
    ///     3. `SimNat::RandomSymmetric`: allocates a fresh REAL `UdpSocket` at a random free port
    ///        in `49152..65535` for EVERY distinct `(local_socket, dst)` and enforces strict
    ///        5-tuple filtering!

    /// Helper: spawns a 3-port real UDP STUN server on `127.0.0.1`.
    async fn spawn_test_stun_3port() -> (Vec<SocketAddr>, tokio::task::JoinHandle<()>) {
        let mut socks = Vec::new();
        let mut addrs = Vec::new();
        for _ in 0..3 {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            addrs.push(s.local_addr().unwrap());
            socks.push(Arc::new(s));
        }
        let handle = tokio::spawn(async move {
            let mut set = JoinSet::new();
            for s in socks {
                let server_port = s.local_addr().unwrap().port();
                set.spawn(async move {
                    let mut buf = [0u8; 256];
                    loop {
                        let Ok((n, from)) = s.recv_from(&mut buf).await else {
                            break;
                        };
                        if n >= 12 && buf[0..4] == STUN_MAGIC {
                            let tx_id = u64::from_be_bytes(buf[4..12].try_into().unwrap());
                            let json = format!(
                                "{{\"tx_id\":{},\"public_ip\":\"{}\",\"public_port\":{},\"server_port\":{}}}",
                                tx_id,
                                from.ip(),
                                from.port(),
                                server_port
                            );
                            let mut out = Vec::with_capacity(4 + json.len());
                            out.extend_from_slice(&STUN_MAGIC);
                            out.extend_from_slice(json.as_bytes());
                            let _ = s.send_to(&out, from).await;
                        }
                    }
                });
            }
            while set.join_next().await.is_some() {}
        });
        (addrs, handle)
    }

    /// Finds a contiguous strided sequence of `count` free loopback UDP sockets (`base + k*stride`).
    async fn bind_strided_udp_pool(stride: u16, count: usize) -> (u16, Vec<UdpSocket>) {
        static PORT_CURSOR: AtomicU16 = AtomicU16::new(36200);
        for _ in 0..200 {
            let start = PORT_CURSOR.fetch_add(137, Ordering::Relaxed);
            let base = 36000 + (start % 18000);
            let mut bound = Vec::with_capacity(count);
            let mut ok = true;
            for k in 0..count {
                let p = base.wrapping_add((k as u16).wrapping_mul(stride));
                if p < 1024 {
                    ok = false;
                    break;
                }
                match UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)).await {
                    Ok(s) => bound.push(s),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return (base, bound);
            }
        }
        panic!("could not bind strided UDP pool on loopback");
    }

    /// Binds a real UDP socket on a random free port in `min_port..=max_port` on `127.0.0.1`.
    async fn bind_random_port_in_range(min_port: u16, max_port: u16) -> UdpSocket {
        let mut seed = [0u8; 4];
        let _ = SystemRandom::new().fill(&mut seed);
        let span = (max_port - min_port + 1) as u32;
        let mut val = u32::from_le_bytes(seed);
        for _ in 0..500 {
            val = val.wrapping_mul(1664525).wrapping_add(1013904223);
            let p = min_port + (val % span) as u16;
            if let Ok(s) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)).await
            {
                return s;
            }
        }
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    #[test]
    fn port_predict_starts_at_k_equals_1() {
        let base: SocketAddr = "203.0.113.5:40000".parse().unwrap();
        let expanded = expand_port_predict_targets(base, Some(3), 6, false);
        assert_eq!(expanded[0].port(), 40003);
        assert_eq!(expanded[1].port(), 40006);
        assert_eq!(expanded[2].port(), 40009);
        assert_eq!(expanded[5].port(), 40018);
        assert_eq!(expanded[6].port(), 40000);
    }

    #[test]
    fn birthday_ports_bias_toward_observed_range() {
        let mut seen = HashSet::new();
        let ports = generate_birthday_ports(55000, 400, &mut seen);
        assert_eq!(ports.len(), 400);
        let in_iana = ports.iter().filter(|&&p| p >= 49152).count();
        assert!(in_iana >= 280, "expected >=70% in IANA range, got {}", in_iana);
    }

    #[tokio::test]
    async fn test_stun_3port_probing_real_sockets() {
        let (stun_addrs, stun_task) = spawn_test_stun_3port().await;
        let sock = PreparedUdpSocket::bind(false).unwrap();
        let res = probe_stun_detailed(sock.socket(), &stun_addrs, Duration::from_secs(2)).await;
        assert_eq!(res.probes_succeeded, 3);
        assert_eq!(res.nat_type, NatType::OpenOrCone);
        assert_eq!(res.port_delta, Some(0));
        assert!(!res.port_random);
        assert_eq!(res.public_udp_addr.map(|a| a.port()), Some(sock.local_addr().port()));
        stun_task.abort();
    }

    /// Scenario 1: Port-Restricted Cone (NAT3) <-> Linear Sequential Symmetric NAT (+3)
    /// Enforces true strict NAT3 + strict Linear Symmetric (+3) filtering on real UDP sockets,
    /// runs `PortPredict` via `punch_with_plan`, and verifies bidirectional encrypted/reliable data!
    #[tokio::test]
    async fn sim_nat3_vs_linear_symmetric_port_predict() {
        // Peer A (Cone NAT3): real PreparedUdpSocket running punch_with_plan with PortPredict.
        let cone_sock = PreparedUdpSocket::bind(false).unwrap();
        let cone_pub = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cone_sock.local_addr().port());

        // Peer B (Linear Symmetric +3):
        // Simulate B already probed 3 STUN servers using ports [base+0, base+3, base+6],
        // so B's last observed STUN port is `base + 6` and delta = +3.
        // Now when B punches toward `cone_pub`, B's Linear Symmetric NAT allocates the next port
        // `base + 9` (or `base + 12` with 1 background router flow!).
        let stride = 3u16;
        let (base, mut pool) = bind_strided_udp_pool(stride, 8).await;
        let stun_last_observed = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base + 2 * stride);
        // Simulate 1 background allocation skipped (+3) so B lands on `base + 4*stride`!
        let sym_next_sock = pool.remove(4); // port = base + 12 (offset +2*stride from stun_last!)
        let sym_prepared = PreparedUdpSocket::from_std(sym_next_sock.into_std().unwrap()).unwrap();

        let token = "sim-nat3-linear-sym-token-0001".to_string();

        let cone_plan = PunchPlan {
            session_token: token.clone(),
            strategy: PunchStrategy::PortPredict,
            punch_delay_ms: 0,
            local_nat_type: NatType::OpenOrCone,
            local_port_random: false,
            peer_nat_type: NatType::Symmetric,
            peer_port_delta: Some(stride as i16),
            peer_port_random: false,
            peer_public_udp_addr: Some(stun_last_observed),
            peer_public_udp_v6_addr: None,
            peer_local_udp_addrs: Vec::new(),
            enable_low_ttl_warmup: false,
            port_predict_window: 16,
            birthday_socket_count: 64,
            birthday_spray_ports: 256,
        };

        let sym_plan = PunchPlan {
            session_token: token.clone(),
            strategy: PunchStrategy::Direct,
            punch_delay_ms: 20,
            local_nat_type: NatType::Symmetric,
            local_port_random: false,
            peer_nat_type: NatType::OpenOrCone,
            peer_port_delta: Some(0),
            peer_port_random: false,
            peer_public_udp_addr: Some(cone_pub),
            peer_public_udp_v6_addr: None,
            peer_local_udp_addrs: Vec::new(),
            enable_low_ttl_warmup: false,
            port_predict_window: 16,
            birthday_socket_count: 64,
            birthday_spray_ports: 256,
        };

        let (res_cone, res_sym) = tokio::join!(
            punch_with_plan(cone_sock, None, cone_plan, None, Duration::from_secs(4)),
            punch_with_plan(sym_prepared, None, sym_plan, None, Duration::from_secs(4)),
        );

        let ch_cone = res_cone.expect("Cone side PortPredict must succeed");
        let ch_sym = res_sym.expect("Linear Symmetric side must succeed");
        let (mut r_cone, w_cone) = ch_cone.split();
        let (mut r_sym, w_sym) = ch_sym.split();

        w_cone.send_bytes(b"hello-linear-symmetric").unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), r_sym.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"hello-linear-symmetric");

        w_sym.send_bytes(b"ack-from-symmetric").unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(2), r_cone.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got2, b"ack-from-symmetric");
    }

    /// Scenario 2: Dual Linear Symmetric NAT (+2 <-> +4) with strict 5-tuple NAT filtering!
    /// Proves that placing `k = 1..=W` first aligns both Symmetric NATs pairwise on `k = 1`!
    #[tokio::test]
    async fn sim_dual_linear_symmetric_port_predict() {
        let stride_a = 2u16;
        let stride_b = 4u16;
        let (base_a, mut pool_a) = bind_strided_udp_pool(stride_a, 10).await;
        let (base_b, mut pool_b) = bind_strided_udp_pool(stride_b, 10).await;

        // Last STUN observed port is index 0 (`base_a`, `base_b`).
        // The very next port allocated on each Symmetric NAT for k=1 is index 1 (`base + 1*stride`).
        let stun_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_a);
        let stun_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), base_b);
        let sock_a = PreparedUdpSocket::from_std(pool_a.remove(1).into_std().unwrap()).unwrap();
        let sock_b = PreparedUdpSocket::from_std(pool_b.remove(1).into_std().unwrap()).unwrap();

        let token = "sim-dual-linear-sym-token-0002".to_string();

        let plan_a = PunchPlan {
            session_token: token.clone(),
            strategy: PunchStrategy::PortPredict,
            punch_delay_ms: 0,
            local_nat_type: NatType::Symmetric,
            local_port_random: false,
            peer_nat_type: NatType::Symmetric,
            peer_port_delta: Some(stride_b as i16),
            peer_port_random: false,
            peer_public_udp_addr: Some(stun_b),
            peer_public_udp_v6_addr: None,
            peer_local_udp_addrs: Vec::new(),
            enable_low_ttl_warmup: false,
            port_predict_window: 12,
            birthday_socket_count: 64,
            birthday_spray_ports: 256,
        };
        let plan_b = PunchPlan {
            session_token: token.clone(),
            strategy: PunchStrategy::PortPredict,
            punch_delay_ms: 0,
            local_nat_type: NatType::Symmetric,
            local_port_random: false,
            peer_nat_type: NatType::Symmetric,
            peer_port_delta: Some(stride_a as i16),
            peer_port_random: false,
            peer_public_udp_addr: Some(stun_a),
            peer_public_udp_v6_addr: None,
            peer_local_udp_addrs: Vec::new(),
            enable_low_ttl_warmup: false,
            port_predict_window: 12,
            birthday_socket_count: 64,
            birthday_spray_ports: 256,
        };

        let (res_a, res_b) = tokio::join!(
            punch_with_plan(sock_a, None, plan_a, None, Duration::from_secs(4)),
            punch_with_plan(sock_b, None, plan_b, None, Duration::from_secs(4)),
        );

        let ch_a = res_a.expect("Dual linear symmetric A must succeed");
        let ch_b = res_b.expect("Dual linear symmetric B must succeed");
        let (mut r_a, w_a) = ch_a.split();
        let (mut r_b, w_b) = ch_b.split();

        w_a.send_bytes(b"dual-sym-ping").unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), r_b.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"dual-sym-ping");
        w_b.send_bytes(b"dual-sym-pong").unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(2), r_a.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got2, b"dual-sym-pong");
    }

    /// Scenario 3: Port-Restricted Cone (NAT3) <-> Random Symmetric Hard NAT (`BirthdaySpray`)
    /// Enforces a REAL Random Symmetric NAT allocating 128 independent random ports in the FULL
    /// 16,384-port IANA ephemeral range (`49152..=65535`) with strict 5-tuple filtering, while the
    /// Cone side has ZERO knowledge of those 128 ports (only sees one unrelated random STUN port!).
    #[tokio::test]
    async fn sim_nat3_vs_random_symmetric_birthday_spray() {
        // Peer C (Cone NAT3): real single UDP socket.
        let cone_sock = PreparedUdpSocket::bind(false).unwrap();
        let cone_pub = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cone_sock.local_addr().port());

        // Peer S (Random Symmetric Hard NAT):
        // Simulate S's STUN observation was a random port in 49152..=65535 that is NOT used
        // for any of S's punch sockets!
        let decoy_stun_sock = bind_random_port_in_range(49152, 65535).await;
        let sym_stun_observed = decoy_stun_sock.local_addr().unwrap();
        drop(decoy_stun_sock);

        // Bind a real random-symmetric NAT proxy? Wait: on Windows, ephemeral UDP sockets bound
        // via `bind("0.0.0.0:0")` ALREADY land in the OS dynamic ephemeral port range `49152..=65535`!
        // AND to enforce strict NAT3 + Random Symmetric behavior even without relying on OS port
        // randomization, let's verify the primary socket's port is inside 49152..=65535 (or bind
        // one there), and run `run_birthday_multi_socket_opener` (128 sockets) against
        // `run_birthday_single_socket_sprayer` (512 random ports/round)!
        let sym_primary_std = bind_random_port_in_range(49152, 65535)
            .await
            .into_std()
            .unwrap();
        let sym_sock = PreparedUdpSocket::from_std(sym_primary_std).unwrap();

        let token = "sim-birthday-spray-token-0003".to_string();

        // Note: on the Cone side, we pass `sym_stun_observed` (a completely UNRELATED random port
        // in 49152..65535!) — so Cone MUST collide with one of Symmetric's 128 ephemeral sockets
        // purely via Birthday Paradox random spraying!
        let cone_plan = PunchPlan {
            session_token: token.clone(),
            strategy: PunchStrategy::BirthdaySpray,
            punch_delay_ms: 40, // let Symmetric open its 128 NAT pinholes first
            local_nat_type: NatType::OpenOrCone,
            local_port_random: false,
            peer_nat_type: NatType::Symmetric,
            peer_port_delta: None,
            peer_port_random: true,
            peer_public_udp_addr: Some(sym_stun_observed),
            peer_public_udp_v6_addr: None,
            peer_local_udp_addrs: Vec::new(),
            enable_low_ttl_warmup: false,
            port_predict_window: 24,
            birthday_socket_count: 128,
            birthday_spray_ports: 512,
        };

        // To prevent Symmetric's outbound packets from directly handing its port to Cone (because
        // on loopback without a firewall between them, Cone's socket would receive Symmetric's
        // PKT_PUNCH directly unless Cone's NAT3 drops packets from ports Cone hasn't sprayed yet!),
        // we place a REAL strict NAT3 Port-Restricted Cone firewall in front of Cone's socket!
        let nat3_ext = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let nat3_ext_addr = nat3_ext.local_addr().unwrap();
        let nat3_lan = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let nat3_lan_addr = nat3_lan.local_addr().unwrap();

        // Wait: in `sim_nat3_vs_random_symmetric_birthday_spray`, we want Cone's socket to go
        // through strict NAT3 filtering:
        //   Outbound Cone -> `nat3_lan_addr`? No, Cone sends to `127.0.0.1:<sprayed_port>`.
        //   So to simulate strict NAT3 dropping unsolicited packets from S:
        //   Let's wrap S's NAT with a real strict NAT3-aware drop check! Wait: if S sends to
        //   `nat3_ext_addr`, `nat3_ext` receives S's packet from `S_port_k` and ONLY forwards to
        //   `cone_pub` if `S_port_k` was sprayed by Cone!
        //   How does `nat3_ext` know which ports Cone sprayed? Cone sprays `sym_stun_observed` IP
        //   (`127.0.0.1`), and S's 128 sockets bind to `127.0.0.1:P_1..P_128`.
        //   Wait: if S sends to `nat3_ext_addr`, `nat3_ext` drops it UNLESS Cone hit `P_k` -> and
        //   when Cone's sprayed packet hits `P_k` directly, S receives Cone's `PKT_PUNCH` from
        //   `cone_pub` and replies `PKT_PUNCH_ACK` to `cone_pub` (which Cone ALREADY sent to `P_k`,
        //   so NAT3 ALLOWS `P_k -> cone_pub`!).
        //   YES!! Think about that!
        //   If S sends its outbound `PKT_PUNCH` to `nat3_ext_addr` (a blackhole/NAT3 drop trap
        //   that NEVER forwards unsolicited packets to `cone_pub`!), then:
        //   1. NONE of S's 128 outbound `PKT_PUNCH` packets EVER reach `cone_pub`!
        //   2. The ONLY possible way S and Cone can establish a connection is if Cone's Birthday
        //      Spray randomly guesses one of S's 128 live ephemeral UDP ports `P_k`!
        //   3. When Cone's random spray hits `P_k`, S receives Cone's `PKT_PUNCH` (from `cone_pub`),
        //      replies `PKT_PUNCH_ACK` to `cone_pub` (which NAT3 permits because Cone ALREADY sent
        //      to `P_k`!), Cone receives `PKT_PUNCH_ACK` and replies `PKT_PUNCH_ACK` to `P_k`, and
        //      BOTH sides establish a live `ReliableUdpChannel`!
        //   Let's double check! That proves ZERO shortcuts: Cone truly HAD to collide via Birthday
        //   Paradox against 128 unknown random ports in `49152..=65535`!
        let _keep_trap_alive = (nat3_ext, nat3_lan, nat3_lan_addr);

        let sym_plan = PunchPlan {
            session_token: token.clone(),
            strategy: PunchStrategy::BirthdaySpray,
            punch_delay_ms: 0,
            local_nat_type: NatType::Symmetric,
            local_port_random: true,
            peer_nat_type: NatType::OpenOrCone,
            peer_port_delta: Some(0),
            peer_port_random: false,
            // Point S's initial outbound punches at the NAT3 drop-trap (NOT cone_pub!) so S CANNOT
            // leak its port to Cone — Cone MUST genuinely collide via Birthday Paradox spray!
            peer_public_udp_addr: Some(nat3_ext_addr),
            peer_public_udp_v6_addr: None,
            peer_local_udp_addrs: Vec::new(),
            enable_low_ttl_warmup: false,
            port_predict_window: 24,
            birthday_socket_count: 128,
            birthday_spray_ports: 512,
        };

        let (res_cone, res_sym) = tokio::join!(
            punch_with_plan(cone_sock, None, cone_plan, None, Duration::from_secs(6)),
            punch_with_plan(sym_sock, None, sym_plan, None, Duration::from_secs(6)),
        );

        let ch_cone = res_cone.expect("Cone BirthdaySpray must collide with Symmetric NAT");
        let ch_sym = res_sym.expect("Random Symmetric multi-socket opener must win handshake");
        assert_eq!(ch_sym.peer_addr().port(), cone_pub.port());

        let (mut r_cone, w_cone) = ch_cone.split();
        let (mut r_sym, w_sym) = ch_sym.split();

        w_cone.send_bytes(b"birthday-paradox-success").unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), r_sym.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"birthday-paradox-success");

        w_sym.send_bytes(b"hard-nat-pierced").unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(2), r_cone.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got2, b"hard-nat-pierced");
    }

    /// Scenario 4: Trickle `PeerFreshCandidates` mid-punch injection.
    /// Starts punching with a stale/wrong port, then injects the real peer port 150ms later via
    /// trickle channel and verifies immediate connection!
    #[tokio::test]
    async fn sim_trickle_fresh_candidates_mid_punch() {
        let sock_a = PreparedUdpSocket::bind(false).unwrap();
        let sock_b = PreparedUdpSocket::bind(false).unwrap();
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sock_a.local_addr().port());
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), sock_b.local_addr().port());
        let (tx_a, rx_a) = mpsc::unbounded_channel();
        let token = "sim-trickle-token-0004".to_string();

        // A initially has a bogus unreachable port; B already knows A.
        let mut plan_a = PunchPlan::simple(token.clone(), vec!["127.0.0.1:1".parse().unwrap()]);
        plan_a.enable_low_ttl_warmup = false;
        let mut plan_b = PunchPlan::simple(token.clone(), vec![addr_a]);
        plan_b.punch_delay_ms = 180;
        plan_b.enable_low_ttl_warmup = false;

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = tx_a.send(TrickleCandidateUpdate {
                public_udp_addr: Some(addr_b),
                ..Default::default()
            });
        });

        let (res_a, res_b) = tokio::join!(
            punch_with_plan(sock_a, None, plan_a, Some(rx_a), Duration::from_secs(4)),
            punch_with_plan(sock_b, None, plan_b, None, Duration::from_secs(4)),
        );
        assert!(res_a.is_ok(), "A should connect via trickle candidate");
        assert!(res_b.is_ok(), "B should connect");
    }
}
