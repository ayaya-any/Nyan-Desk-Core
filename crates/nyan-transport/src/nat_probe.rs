//! Multi-port STUN NAT-profile probing (Cone vs Linear Symmetric delta vs Random Symmetric)
//! and zero-dependency active router port mapping (NAT-PMP RFC 6886, PCP RFC 6887, UPnP IGD).

use crate::reliable_udp::{adapt_target_addr, is_global_unicast_v6};
use nyan_wire::{build_stun_probe_packet, parse_stun_probe_response, NatType};
use ring::rand::{SecureRandom, SystemRandom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Detailed NAT characteristics discovered by probing 2-3 STUN endpoints from the same UDP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatProbeResult {
    /// Most recently observed IPv4 reflexive endpoint (for linear symmetric NAT this is the
    /// latest allocation, so the next flow will typically land at `port + port_delta`).
    pub public_udp_addr: Option<SocketAddr>,
    /// Most recently observed Global Unicast IPv6 reflexive endpoint, if probed over IPv6.
    pub public_udp_v6_addr: Option<SocketAddr>,
    pub nat_type: NatType,
    /// Detected linear port allocation stride (e.g. `+1`, `+2`, `-1`). `Some(0)` for Cone NAT.
    pub port_delta: Option<i16>,
    /// `true` when 3-port probing shows unpredictable/random port allocation (Hard Symmetric NAT).
    pub port_random: bool,
    /// Estimated RTT to the STUN server in milliseconds.
    pub rtt_ms: u32,
    /// Number of STUN endpoints that replied.
    pub probes_succeeded: usize,
}

impl Default for NatProbeResult {
    fn default() -> Self {
        Self {
            public_udp_addr: None,
            public_udp_v6_addr: None,
            nat_type: NatType::Unknown,
            port_delta: None,
            port_random: false,
            rtt_ms: 0,
            probes_succeeded: 0,
        }
    }
}

/// Classifies NAT type, linear port-stride `delta`, and randomness from ordered STUN observations
/// collected from the SAME local UDP socket against distinct STUN endpoints.
pub fn classify_nat_observations(observations: &[(IpAddr, u16)]) -> (NatType, Option<i16>, bool) {
    if observations.is_empty() {
        return (NatType::Unknown, None, false);
    }
    if observations.len() == 1 {
        return (NatType::OpenOrCone, Some(0), false);
    }

    let first_ip = observations[0].0;
    let same_ip = observations.iter().all(|(ip, _)| *ip == first_ip);
    let ports: Vec<u16> = observations.iter().map(|(_, p)| *p).collect();

    if same_ip && ports.iter().all(|&p| p == ports[0]) {
        return (NatType::OpenOrCone, Some(0), false);
    }

    if !same_ip {
        // Multi-WAN / multi-IP carrier-grade NAT pool: cannot predict ports reliably.
        return (NatType::Symmetric, None, true);
    }

    if ports.len() == 2 {
        let d1 = ports[1].wrapping_sub(ports[0]) as i16;
        if d1 != 0 && d1.abs() <= 64 {
            return (NatType::Symmetric, Some(d1), false);
        }
        return (NatType::Symmetric, None, true);
    }

    // 3+ probes: compare consecutive deltas d1 = p1 - p0, d2 = p2 - p1.
    let d1 = ports[1].wrapping_sub(ports[0]) as i16;
    let d2 = ports[2].wrapping_sub(ports[1]) as i16;

    // Exact linear stride (or constant +1/+2/+N).
    if d1 == d2 && d1 != 0 && d1.abs() <= 64 {
        return (NatType::Symmetric, Some(d1), false);
    }

    // Linear stride with slight background router traffic jitter (same direction, small gap).
    if d1 != 0
        && d2 != 0
        && d1.signum() == d2.signum()
        && d1.abs() <= 24
        && d2.abs() <= 24
        && (d2 - d1).abs() <= 6
    {
        // Use the smaller magnitude as the router's true base stride (background traffic only adds).
        let base_mag = d1.abs().min(d2.abs()).max(1);
        return (NatType::Symmetric, Some(d1.signum() * base_mag), false);
    }

    // If first two matched Cone but third jumped, or strides are inconsistent/large -> random.
    (NatType::Symmetric, None, true)
}

fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    let rng = SystemRandom::new();
    if rng.fill(&mut buf).is_ok() {
        u64::from_be_bytes(buf)
    } else {
        0x4E59_414E_5354_554E
    }
}

/// Probes 1..=3 STUN endpoints sequentially on `socket` to detect NAT type, linear port stride,
/// randomness, and RTT without racing port allocations on sequential Symmetric NATs.
pub async fn probe_stun_detailed(
    socket: &UdpSocket,
    stun_targets: &[SocketAddr],
    timeout: Duration,
) -> NatProbeResult {
    if stun_targets.is_empty() {
        return NatProbeResult::default();
    }

    let socket_is_v6 = socket
        .local_addr()
        .map(|a| a.is_ipv6())
        .unwrap_or(false);

    let adapted: Vec<SocketAddr> = stun_targets
        .iter()
        .filter_map(|&t| adapt_target_addr(socket_is_v6, t))
        .collect();
    if adapted.is_empty() {
        return NatProbeResult::default();
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let per_probe_cap = Duration::from_millis(
        ((timeout.as_millis() as u64) / (adapted.len() as u64).max(1)).clamp(160, 450),
    );

    let base_tx = random_u64() & 0x7FFF_FFFF_FFFF_FF00;
    let mut v4_obs: Vec<(IpAddr, u16)> = Vec::new();
    let mut v6_obs: Vec<(IpAddr, u16)> = Vec::new();
    let mut rtts_ms: Vec<u32> = Vec::new();
    let mut buf = [0u8; 512];

    for (idx, &target) in adapted.iter().enumerate() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let tx_id = base_tx.wrapping_add(idx as u64 + 1);
        let pkt = build_stun_probe_packet(tx_id);
        let sent_at = Instant::now();
        if socket.send_to(&pkt, target).await.is_err() {
            continue;
        }

        let probe_deadline = (now + per_probe_cap).min(deadline);
        let retry_at = now + Duration::from_millis(140);
        let mut retried = false;

        loop {
            let cur = tokio::time::Instant::now();
            if cur >= probe_deadline {
                break;
            }
            let wait_until = if !retried && retry_at < probe_deadline {
                retry_at
            } else {
                probe_deadline
            };

            match tokio::time::timeout_at(wait_until, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, _from))) => {
                    if let Some(resp) = parse_stun_probe_response(&buf[..n]) {
                        if resp.tx_id == tx_id && resp.public_port > 0 {
                            if let Ok(parsed_ip) = resp.public_ip.parse::<IpAddr>() {
                                let normalized_ip = match parsed_ip {
                                    IpAddr::V6(v6) => v6
                                        .to_ipv4_mapped()
                                        .map(IpAddr::V4)
                                        .unwrap_or(IpAddr::V6(v6)),
                                    IpAddr::V4(v4) => IpAddr::V4(v4),
                                };
                                let rtt = sent_at.elapsed().as_millis().min(u32::MAX as u128) as u32;
                                rtts_ms.push(rtt.max(1));
                                match normalized_ip {
                                    IpAddr::V4(_) => v4_obs.push((normalized_ip, resp.public_port)),
                                    IpAddr::V6(_) => v6_obs.push((normalized_ip, resp.public_port)),
                                }
                                break;
                            }
                        }
                    }
                }
                Ok(Err(_)) => continue,
                Err(_) => {
                    if !retried && tokio::time::Instant::now() < probe_deadline {
                        retried = true;
                        let _ = socket.send_to(&pkt, target).await;
                    } else {
                        break;
                    }
                }
            }
        }
    }

    let public_udp_addr = v4_obs.last().map(|&(ip, port)| SocketAddr::new(ip, port));
    let public_udp_v6_addr = v6_obs.last().and_then(|&(ip, port)| match ip {
        IpAddr::V6(v6) if is_global_unicast_v6(v6) => Some(SocketAddr::new(IpAddr::V6(v6), port)),
        _ => None,
    });

    // Prefer IPv4 observations for NAT classification (IPv6 normally has no NAT).
    let (nat_type, port_delta, port_random) = if !v4_obs.is_empty() {
        classify_nat_observations(&v4_obs)
    } else if !v6_obs.is_empty() {
        classify_nat_observations(&v6_obs)
    } else {
        (NatType::Unknown, None, false)
    };

    let rtt_ms = if rtts_ms.is_empty() {
        0
    } else {
        rtts_ms.sort_unstable();
        rtts_ms[rtts_ms.len() / 2]
    };

    NatProbeResult {
        public_udp_addr,
        public_udp_v6_addr,
        nat_type,
        port_delta,
        port_random,
        rtt_ms,
        probes_succeeded: v4_obs.len() + v6_obs.len(),
    }
}

/// Returns `true` if `ip` is a globally routable public IPv4 address (not private/CGNAT/loopback).
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }
    // Carrier-Grade NAT RFC 6598: 100.64.0.0/10
    if oct[0] == 100 && (oct[1] & 0xC0) == 64 {
        return false;
    }
    // Benchmark / reserved 198.18.0.0/15, 0.0.0.0/8, 240.0.0.0/4
    if oct[0] == 0 || oct[0] >= 240 || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)) {
        return false;
    }
    true
}

/// Active router port mapping protocol that succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortMappingProtocol {
    NatPmp,
    Pcp,
    UpnpIgd,
}

impl PortMappingProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NatPmp => "NAT-PMP",
            Self::Pcp => "PCP",
            Self::UpnpIgd => "UPnP-IGD",
        }
    }
}

/// Successful active router port mapping result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMappingResult {
    pub protocol: PortMappingProtocol,
    pub external_addr: SocketAddr,
    pub internal_port: u16,
    pub lifetime_secs: u32,
    pub gateway: IpAddr,
}

/// Discovers the primary LAN IPv4 address via OS routing table (no packets sent).
pub fn detect_primary_local_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

fn candidate_gateways_for_local_ip(local_ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    let [a, b, c, d] = local_ip.octets();
    let mut gws = Vec::with_capacity(3);
    for last in [1u8, 254u8, 2u8] {
        if last != d {
            gws.push(Ipv4Addr::new(a, b, c, last));
        }
    }
    gws
}

/// Attempts zero-dependency active router port mapping via NAT-PMP (RFC 6886), PCP (RFC 6887),
/// and UPnP IGD concurrently within `timeout`. Returns `None` if behind CGNAT / unsupported router.
pub async fn try_map_router_port(
    local_port: u16,
    is_tcp: bool,
    lifetime_secs: u32,
    timeout: Duration,
) -> Option<PortMappingResult> {
    if local_port == 0 {
        return None;
    }
    let local_ip = detect_primary_local_ipv4()?;
    let gateways = candidate_gateways_for_local_ip(local_ip);
    let lifetime = lifetime_secs.clamp(120, 7200);

    tokio::time::timeout(timeout, async move {
        let pmp_fut = try_nat_pmp_or_pcp(&gateways, local_ip, local_port, is_tcp, lifetime);
        let upnp_fut = try_upnp_igd(&gateways, local_ip, local_port, is_tcp, lifetime);
        tokio::pin!(pmp_fut);
        tokio::pin!(upnp_fut);

        let mut pmp_done = false;
        let mut upnp_done = false;
        while !pmp_done || !upnp_done {
            tokio::select! {
                res = &mut pmp_fut, if !pmp_done => {
                    pmp_done = true;
                    if let Some(mapped) = res {
                        return Some(mapped);
                    }
                }
                res = &mut upnp_fut, if !upnp_done => {
                    upnp_done = true;
                    if let Some(mapped) = res {
                        return Some(mapped);
                    }
                }
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

/// Parses a 12-byte NAT-PMP External Address Response (RFC 6886 Section 3.2).
pub fn parse_nat_pmp_external_ip_response(buf: &[u8]) -> Option<Result<Ipv4Addr, u16>> {
    if buf.len() < 12 || buf[0] != 0 || buf[1] != 128 {
        return None;
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return Some(Err(result_code));
    }
    Some(Ok(Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11])))
}

/// Parses a 16-byte NAT-PMP Mapping Response (RFC 6886 Section 3.3).
/// Returns `Some(Ok((external_port, lifetime_secs)))` or `Some(Err(result_code))`.
pub fn parse_nat_pmp_map_response(buf: &[u8], is_tcp: bool) -> Option<Result<(u16, u32), u16>> {
    let expected_op = if is_tcp { 130 } else { 129 };
    if buf.len() < 16 || buf[0] != 0 || buf[1] != expected_op {
        return None;
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return Some(Err(result_code));
    }
    let ext_port = u16::from_be_bytes([buf[10], buf[11]]);
    let lifetime = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if ext_port == 0 {
        return Some(Err(4));
    }
    Some(Ok((ext_port, lifetime)))
}

/// Builds a 60-byte PCP v2 MAP Request packet (RFC 6887 Section 11.1).
pub fn build_pcp_map_request(
    local_ip: Ipv4Addr,
    local_port: u16,
    is_tcp: bool,
    lifetime_secs: u32,
    nonce: [u8; 12],
) -> [u8; 60] {
    let mut pkt = [0u8; 60];
    pkt[0] = 2; // PCP version 2
    pkt[1] = 1; // Opcode MAP (R=0)
    pkt[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    let mapped_v6 = local_ip.to_ipv6_mapped().octets();
    pkt[8..24].copy_from_slice(&mapped_v6);
    pkt[24..36].copy_from_slice(&nonce);
    pkt[36] = if is_tcp { 6 } else { 17 }; // TCP=6, UDP=17
    pkt[40..42].copy_from_slice(&local_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&local_port.to_be_bytes());
    // Suggested external IP = ::ffff:0.0.0.0
    pkt[54] = 0xFF;
    pkt[55] = 0xFF;
    pkt
}

/// Parses a 60-byte PCP v2 MAP Response (RFC 6887 Section 11.1).
pub fn parse_pcp_map_response(
    buf: &[u8],
    expected_nonce: &[u8; 12],
) -> Option<(IpAddr, u16, u32)> {
    if buf.len() < 60 || buf[0] != 2 || buf[1] != 0x81 {
        return None;
    }
    let result_code = buf[3];
    if result_code != 0 {
        return None;
    }
    if &buf[24..36] != expected_nonce {
        return None;
    }
    let lifetime = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ext_port = u16::from_be_bytes([buf[42], buf[43]]);
    if ext_port == 0 {
        return None;
    }
    let mut ip_bytes = [0u8; 16];
    ip_bytes.copy_from_slice(&buf[44..60]);
    let v6 = Ipv6Addr::from(ip_bytes);
    let ip = v6
        .to_ipv4_mapped()
        .map(IpAddr::V4)
        .unwrap_or(IpAddr::V6(v6));
    Some((ip, ext_port, lifetime))
}

async fn try_nat_pmp_or_pcp(
    gateways: &[Ipv4Addr],
    local_ip: Ipv4Addr,
    local_port: u16,
    is_tcp: bool,
    lifetime_secs: u32,
) -> Option<PortMappingResult> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let mut buf = [0u8; 128];

    // Step 1: Try NAT-PMP External Address probe against all candidate gateways.
    for &gw in gateways {
        let gw_addr = SocketAddr::new(IpAddr::V4(gw), 5351);
        let _ = sock.send_to(&[0u8, 0u8], gw_addr).await;
    }

    let mut pmp_gw: Option<(Ipv4Addr, Ipv4Addr)> = None;
    let mut try_pcp_gw: Option<Ipv4Addr> = None;
    if let Ok(Ok((n, from))) =
        tokio::time::timeout(Duration::from_millis(350), sock.recv_from(&mut buf)).await
    {
        if let IpAddr::V4(gw) = from.ip() {
            if let Some(res) = parse_nat_pmp_external_ip_response(&buf[..n]) {
                match res {
                    Ok(ext_ip) => pmp_gw = Some((gw, ext_ip)),
                    Err(1) => try_pcp_gw = Some(gw), // Unsupported version -> try PCP v2
                    Err(_) => {}
                }
            } else if n >= 4 && buf[0] == 2 {
                try_pcp_gw = Some(gw);
            }
        }
    }

    if let Some((gw, ext_ip)) = pmp_gw {
        if is_public_ipv4(ext_ip) {
            let mut req = [0u8; 12];
            req[0] = 0;
            req[1] = if is_tcp { 2 } else { 1 };
            req[4..6].copy_from_slice(&local_port.to_be_bytes());
            req[6..8].copy_from_slice(&local_port.to_be_bytes());
            req[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
            let gw_addr = SocketAddr::new(IpAddr::V4(gw), 5351);
            let _ = sock.send_to(&req, gw_addr).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(400), sock.recv_from(&mut buf)).await
            {
                if let Some(Ok((ext_port, granted_life))) =
                    parse_nat_pmp_map_response(&buf[..n], is_tcp)
                {
                    return Some(PortMappingResult {
                        protocol: PortMappingProtocol::NatPmp,
                        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), ext_port),
                        internal_port: local_port,
                        lifetime_secs: granted_life,
                        gateway: IpAddr::V4(gw),
                    });
                }
            }
        }
    }

    // Step 2: Try PCP v2 MAP (RFC 6887) if NAT-PMP didn't succeed.
    let mut nonce = [0u8; 12];
    let _ = SystemRandom::new().fill(&mut nonce);
    let pcp_req = build_pcp_map_request(local_ip, local_port, is_tcp, lifetime_secs, nonce);
    let pcp_targets: Vec<Ipv4Addr> = if let Some(gw) = try_pcp_gw {
        vec![gw]
    } else {
        gateways.to_vec()
    };
    for gw in pcp_targets {
        let _ = sock
            .send_to(&pcp_req, SocketAddr::new(IpAddr::V4(gw), 5351))
            .await;
    }

    if let Ok(Ok((n, from))) =
        tokio::time::timeout(Duration::from_millis(400), sock.recv_from(&mut buf)).await
    {
        if let Some((ext_ip, ext_port, granted_life)) = parse_pcp_map_response(&buf[..n], &nonce) {
            let routable = match ext_ip {
                IpAddr::V4(v4) => is_public_ipv4(v4),
                IpAddr::V6(v6) => is_global_unicast_v6(v6),
            };
            if routable {
                return Some(PortMappingResult {
                    protocol: PortMappingProtocol::Pcp,
                    external_addr: SocketAddr::new(ext_ip, ext_port),
                    internal_port: local_port,
                    lifetime_secs: granted_life,
                    gateway: from.ip(),
                });
            }
        }
    }

    None
}

/// Extracts `LOCATION: http://...` URL from an SSDP M-SEARCH response.
pub fn parse_ssdp_location(response: &str) -> Option<String> {
    for line in response.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once(':') {
            if key.trim().eq_ignore_ascii_case("location") {
                let url = val.trim();
                if url.starts_with("http://") {
                    return Some(url.to_string());
                }
            }
        }
    }
    None
}

/// Parses `http://host[:port]/path` into `(host, port, path)`.
pub fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed_port = p.parse::<u16>().ok()?;
        (h.to_string(), parsed_port)
    } else {
        (authority.to_string(), 80u16)
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path.to_string()))
}

/// Extracts `(service_type, control_url)` for `WANIPConnection` or `WANPPPConnection` from UPnP XML.
pub fn parse_upnp_control_url(xml: &str) -> Option<(String, String)> {
    const TARGET_SERVICES: &[&str] = &[
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];

    for service_type in TARGET_SERVICES {
        if let Some(pos) = xml.find(service_type) {
            // Search forward inside the enclosing <service>...</service> block.
            let tail = &xml[pos..];
            let block_end = tail.find("</service>").unwrap_or(tail.len().min(2048));
            let block = &tail[..block_end];
            if let Some(ctrl) = extract_xml_tag(block, "controlURL") {
                return Some(((*service_type).to_string(), ctrl));
            }
        }
    }
    None
}

/// Extracts `<NewExternalIPAddress>...</NewExternalIPAddress>` from a UPnP SOAP response.
pub fn parse_upnp_external_ip(soap_xml: &str) -> Option<Ipv4Addr> {
    let text = extract_xml_tag(soap_xml, "NewExternalIPAddress")?;
    text.trim().parse::<Ipv4Addr>().ok()
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}", tag);
    let close = format!("</{}>", tag);
    let start_idx = xml.find(&open)?;
    let after_open = &xml[start_idx + open.len()..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let end_idx = body.find(&close)?;
    Some(body[..end_idx].trim().to_string())
}

async fn http_request_simple(
    host: &str,
    port: u16,
    raw_request: &str,
    timeout: Duration,
) -> Option<String> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()?;
    tokio::time::timeout(timeout, stream.write_all(raw_request.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut resp = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() || resp.len() >= 64 * 1024 {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => resp.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    String::from_utf8(resp).ok()
}

async fn try_upnp_igd(
    gateways: &[Ipv4Addr],
    local_ip: Ipv4Addr,
    local_port: u16,
    is_tcp: bool,
    lifetime_secs: u32,
) -> Option<PortMappingResult> {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(local_ip), 0))
        .await
        .ok()?;

    let search_targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
    ];
    let multicast_addr: SocketAddr = "239.255.255.250:1900".parse().ok()?;

    for st in search_targets {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {}\r\n\r\n",
            st
        );
        let _ = sock.send_to(msg.as_bytes(), multicast_addr).await;
        if let Some(&gw) = gateways.first() {
            let _ = sock
                .send_to(msg.as_bytes(), SocketAddr::new(IpAddr::V4(gw), 1900))
                .await;
        }
    }

    let mut location_url: Option<String> = None;
    let mut gateway_ip: Option<IpAddr> = None;
    let mut buf = [0u8; 2048];
    let ssdp_deadline = tokio::time::Instant::now() + Duration::from_millis(550);
    while tokio::time::Instant::now() < ssdp_deadline {
        let rem = ssdp_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if let Ok(text) = std::str::from_utf8(&buf[..n]) {
                    if let Some(loc) = parse_ssdp_location(text) {
                        location_url = Some(loc);
                        gateway_ip = Some(from.ip());
                        break;
                    }
                }
            }
            _ => break,
        }
    }

    let location = location_url?;
    let (host, port, desc_path) = parse_http_url(&location)?;
    let gw_ip = gateway_ip.unwrap_or(IpAddr::V4(gateways.first().copied()?));

    // Fetch IGD description XML.
    let get_req = format!(
        "GET {} HTTP/1.0\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        desc_path, host, port
    );
    let desc_resp = http_request_simple(&host, port, &get_req, Duration::from_millis(500)).await?;
    let (service_type, raw_ctrl_url) = parse_upnp_control_url(&desc_resp)?;

    let (ctrl_host, ctrl_port, ctrl_path) = if raw_ctrl_url.starts_with("http://") {
        parse_http_url(&raw_ctrl_url)?
    } else if raw_ctrl_url.starts_with('/') {
        (host.clone(), port, raw_ctrl_url)
    } else {
        (host.clone(), port, format!("/{}", raw_ctrl_url))
    };

    // SOAP AddPortMapping
    let proto_str = if is_tcp { "TCP" } else { "UDP" };
    let add_body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:AddPortMapping xmlns:u=\"{svc}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{port}</NewExternalPort>\
         <NewProtocol>{proto}</NewProtocol>\
         <NewInternalPort>{port}</NewInternalPort>\
         <NewInternalClient>{ip}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>NyanDesk</NewPortMappingDescription>\
         <NewLeaseDuration>{lease}</NewLeaseDuration>\
         </u:AddPortMapping>\
         </s:Body></s:Envelope>",
        svc = service_type,
        port = local_port,
        proto = proto_str,
        ip = local_ip,
        lease = lifetime_secs
    );
    let add_req = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{}#AddPortMapping\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ctrl_path,
        ctrl_host,
        ctrl_port,
        service_type,
        add_body.len(),
        add_body
    );
    let add_resp =
        http_request_simple(&ctrl_host, ctrl_port, &add_req, Duration::from_millis(500)).await?;
    if !add_resp.contains("200 OK") && !add_resp.contains("AddPortMappingResponse") {
        return None;
    }

    // SOAP GetExternalIPAddress
    let ext_body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:GetExternalIPAddress xmlns:u=\"{svc}\"/></s:Body></s:Envelope>",
        svc = service_type
    );
    let ext_req = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{}#GetExternalIPAddress\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ctrl_path,
        ctrl_host,
        ctrl_port,
        service_type,
        ext_body.len(),
        ext_body
    );
    let ext_resp =
        http_request_simple(&ctrl_host, ctrl_port, &ext_req, Duration::from_millis(500)).await?;
    let ext_ip = parse_upnp_external_ip(&ext_resp)?;
    if !is_public_ipv4(ext_ip) {
        return None;
    }

    Some(PortMappingResult {
        protocol: PortMappingProtocol::UpnpIgd,
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), local_port),
        internal_port: local_port,
        lifetime_secs,
        gateway: gw_ip,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_cone_linear_and_random_nat() {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        assert_eq!(
            classify_nat_observations(&[(ip, 40000), (ip, 40000), (ip, 40000)]),
            (NatType::OpenOrCone, Some(0), false)
        );
        assert_eq!(
            classify_nat_observations(&[(ip, 40000), (ip, 40002), (ip, 40004)]),
            (NatType::Symmetric, Some(2), false)
        );
        // Jittered linear (+1 then +3 due to 2 background NAT flows)
        assert_eq!(
            classify_nat_observations(&[(ip, 40000), (ip, 40001), (ip, 40004)]),
            (NatType::Symmetric, Some(1), false)
        );
        // Negative linear stride
        assert_eq!(
            classify_nat_observations(&[(ip, 50000), (ip, 49999), (ip, 49998)]),
            (NatType::Symmetric, Some(-1), false)
        );
        // Random hard symmetric
        assert_eq!(
            classify_nat_observations(&[(ip, 41234), (ip, 58102), (ip, 23911)]),
            (NatType::Symmetric, None, true)
        );
        // Multi-WAN IP pool
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        assert_eq!(
            classify_nat_observations(&[(ip, 40000), (ip2, 40001), (ip, 40002)]),
            (NatType::Symmetric, None, true)
        );
    }

    #[test]
    fn parse_nat_pmp_and_pcp_packets() {
        let ext_resp = [0u8, 128, 0, 0, 0, 0, 0, 10, 203, 0, 113, 42];
        assert_eq!(
            parse_nat_pmp_external_ip_response(&ext_resp),
            Some(Ok(Ipv4Addr::new(203, 0, 113, 42)))
        );

        let mut map_resp = [0u8; 16];
        map_resp[0] = 0;
        map_resp[1] = 129; // UDP map reply
        map_resp[8..10].copy_from_slice(&19527u16.to_be_bytes());
        map_resp[10..12].copy_from_slice(&45678u16.to_be_bytes());
        map_resp[12..16].copy_from_slice(&3600u32.to_be_bytes());
        assert_eq!(
            parse_nat_pmp_map_response(&map_resp, false),
            Some(Ok((45678, 3600)))
        );

        let nonce = [7u8; 12];
        let mut pcp_resp =
            build_pcp_map_request(Ipv4Addr::new(192, 168, 1, 10), 19527, false, 1800, nonce);
        pcp_resp[1] = 0x81; // response bit
        pcp_resp[42..44].copy_from_slice(&51234u16.to_be_bytes());
        pcp_resp[44..60].copy_from_slice(&Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped().octets());
        assert_eq!(
            parse_pcp_map_response(&pcp_resp, &nonce),
            Some((IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 51234, 1800))
        );
    }

    #[test]
    fn parse_upnp_ssdp_and_soap_responses() {
        let ssdp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:49152/igd.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(ssdp).as_deref(),
            Some("http://192.168.1.1:49152/igd.xml")
        );
        assert_eq!(
            parse_http_url("http://192.168.1.1:49152/igd.xml"),
            Some(("192.168.1.1".to_string(), 49152, "/igd.xml".to_string()))
        );

        let xml = "<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/upnp/control/WANIPConn1</controlURL></service></root>";
        assert_eq!(
            parse_upnp_control_url(xml),
            Some((
                "urn:schemas-upnp-org:service:WANIPConnection:1".to_string(),
                "/upnp/control/WANIPConn1".to_string()
            ))
        );

        let soap = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>8.8.4.4</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
        assert_eq!(
            parse_upnp_external_ip(soap),
            Some(Ipv4Addr::new(8, 8, 4, 4))
        );
        assert!(is_public_ipv4(Ipv4Addr::new(8, 8, 4, 4)));
        assert!(!is_public_ipv4(Ipv4Addr::new(198, 51, 100, 77))); // RFC 5737 documentation range
        assert!(!is_public_ipv4(Ipv4Addr::new(100, 64, 10, 1)));
        assert!(!is_public_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
    }
}
