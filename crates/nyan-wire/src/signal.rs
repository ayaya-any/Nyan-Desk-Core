use serde::{Deserialize, Serialize};

/// Maximum signaling JSON frame size (256 KB safety limit).
pub const MAX_SIGNAL_FRAME_LEN: usize = 256 * 1024;

/// Binary magic header for UDP STUN / Reflexive probe packets ("NYST").
pub const STUN_MAGIC: [u8; 4] = *b"NYST";

/// Binary magic header for TCP Relay pairing handshake ("NYRL").
pub const RELAY_MAGIC: [u8; 4] = *b"NYRL";
pub const RELAY_VERSION: u8 = 1;

/// Fixed 40-byte binary relay handshake:
/// `[4B "NYRL"][1B version=1][1B role: 0=Host, 1=Client][2B reserved][32B ASCII hex session_token]`
pub const RELAY_HANDSHAKE_LEN: usize = 40;

/// 4-byte relay server response:
/// `[2B "OK" or "ER"][1B status_code][1B reserved]`
pub const RELAY_RESPONSE_OK: [u8; 4] = [b'O', b'K', 0, 0];
pub const RELAY_RESPONSE_ERR_INVALID: [u8; 4] = [b'E', b'R', 1, 0];
pub const RELAY_RESPONSE_ERR_EXPIRED: [u8; 4] = [b'E', b'R', 2, 0];
pub const RELAY_RESPONSE_ERR_FULL: [u8; 4] = [b'E', b'R', 3, 0];
pub const RELAY_RESPONSE_ERR_DUPLICATE: [u8; 4] = [b'E', b'R', 4, 0];

/// Binary magic header for authenticated Relay -> P2P hot-upgrade handshake ("NYUP").
pub const PATH_UPGRADE_MAGIC: [u8; 4] = *b"NYUP";
/// Fixed 41-byte path upgrade proof packet: `[4B "NYUP"][4B epoch_u32_BE][1B role: 0=Host,1=Client][32B HMAC-SHA256]`
pub const PATH_UPGRADE_HANDSHAKE_LEN: usize = 41;

/// High-level NAT hole-punching strategy selected by `Nyan-Desk-Service` based on both peers' NAT profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PunchStrategy {
    /// Both peers are Cone/Open/UPnP-mapped: direct synchronized UDP punch.
    #[default]
    Direct,
    /// Both peers have global IPv6: race IPv6 SPI-firewall punch alongside IPv4.
    Ipv6First,
    /// One or both peers have sequential/linear Symmetric NAT: expand predicted `base + k * delta` port window.
    PortPredict,
    /// One peer is Cone/Linear and the other is Random Symmetric (Hard NAT): Birthday Paradox multi-socket spray.
    BirthdaySpray,
    /// Fallback/parallel TCP Simultaneous Open punch for UDP-blocked or heavily UDP-throttled networks.
    TcpSimultaneous,
}

impl PunchStrategy {
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Direct => "直连打洞",
            Self::Ipv6First => "IPv6 优先双栈穿透",
            Self::PortPredict => "线性端口预测穿透",
            Self::BirthdaySpray => "生日悖论多口穿透",
            Self::TcpSimultaneous => "TCP 同时打开穿透",
        }
    }
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountRole {
    Admin,
    Member,
}

impl AccountRole {
    pub fn label_zh(&self) -> &'static str {
        match self {
            AccountRole::Admin => "管理员",
            AccountRole::Member => "普通成员",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    #[default]
    Unknown,
    OpenOrCone,
    Symmetric,
}

impl NatType {
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::OpenOrCone => "Cone NAT (支持打洞)",
            Self::Symmetric => "Symmetric NAT (中继)",
            Self::Unknown => "NAT 探测中",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRole {
    Host = 0,
    Client = 1,
}

impl RelayRole {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Host),
            1 => Some(Self::Client),
            _ => None,
        }
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPeerItem {
    pub device_id: String,
    pub host_name: String,
    pub host_enabled: bool,
    pub nat_type: NatType,
    pub observed_ip: String,
    pub tcp_listen_port: u16,
    pub connected_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StunProbeResponse {
    pub tx_id: u64,
    pub public_ip: String,
    pub public_port: u16,
    pub server_port: u16,
}

/// Build 12-byte STUN probe packet: `["NYST"][u64 tx_id BE]`.
pub fn build_stun_probe_packet(tx_id: u64) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0..4].copy_from_slice(&STUN_MAGIC);
    pkt[4..12].copy_from_slice(&tx_id.to_be_bytes());
    pkt
}

/// Parse STUN probe response datagram (`["NYST"][JSON StunProbeResponse]`).
pub fn parse_stun_probe_response(data: &[u8]) -> Option<StunProbeResponse> {
    if data.len() <= 4 || data[0..4] != STUN_MAGIC {
        return None;
    }
    serde_json::from_slice(&data[4..]).ok()
}

/// Messages sent from Nyan-Desk Client -> Nyan-Desk-Service (Signaling TCP/TLS).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientSignal {
    Register {
        device_id: String,
        host_name: String,
        host_enabled: bool,
        tcp_listen_port: u16,
        local_ips: Vec<String>,
        udp_local_port: u16,
        public_udp_addr: Option<String>,
        nat_type: NatType,
        #[serde(default)]
        account_token: Option<String>,
    },
    AccountLogin {
        username: String,
        password: String,
    },
    AccountLogout {
        #[serde(default)]
        account_token: Option<String>,
    },
    Heartbeat {
        host_enabled: bool,
        udp_local_port: u16,
        public_udp_addr: Option<String>,
        nat_type: NatType,
    },
    QueryPeer {
        target_device_id: String,
    },
    ListAccountPeers,
    ConnectRequest {
        target_device_id: String,
        client_name: String,
        local_ips: Vec<String>,
        udp_local_port: u16,
        public_udp_addr: Option<String>,
        nat_type: NatType,
        prefer_p2p: bool,
    },
    PunchResult {
        session_token: String,
        succeeded: bool,
    },
    FallbackToRelay {
        session_token: String,
    },
    /// Additive NAT capability & multi-probe profile advertisement (backward-compatible with legacy servers).
    NatCapabilities {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(default, skip_serializing_if = "is_false")]
        nat_port_random: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upnp_mapped_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_udp_v6_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_tcp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        rtt_ms: u32,
        #[serde(default, skip_serializing_if = "is_false")]
        supports_parallel_relay: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        supports_birthday_spray: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        supports_tcp_punch: bool,
    },
    /// Trickle fresh STUN / UPnP / dual-stack candidates probed right before hole-punching.
    FreshCandidates {
        session_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_udp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_udp_v6_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_tcp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(default, skip_serializing_if = "is_false")]
        nat_port_random: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        local_udp_addrs: Vec<String>,
    },
}

/// Messages sent from Nyan-Desk-Service -> Nyan-Desk Client (Signaling TCP/TLS).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerSignal {
    RegisterAck {
        ok: bool,
        error: Option<String>,
        observed_ip: String,
        relay_port: u16,
        stun_primary_port: u16,
        stun_secondary_port: u16,
        #[serde(default)]
        account_invalid: bool,
        #[serde(default)]
        account_username: Option<String>,
        #[serde(default)]
        account_display_name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        account_peers: Vec<AccountPeerItem>,
    },
    AccountLoginAck {
        ok: bool,
        error: Option<String>,
        session_token: Option<String>,
        account_id: Option<String>,
        username: Option<String>,
        display_name: Option<String>,
        role: Option<AccountRole>,
    },
    AccountLogoutAck {
        ok: bool,
    },
    HeartbeatAck {
        server_time_ms: i64,
    },
    PeerInfo {
        target_device_id: String,
        online: bool,
        host_enabled: bool,
        host_name: Option<String>,
        nat_type: NatType,
    },
    AccountPeersUpdated {
        peers: Vec<AccountPeerItem>,
    },
    ConnectError {
        target_device_id: String,
        error: String,
    },
    PunchCoordinate {
        session_token: String,
        role: String,
        peer_device_id: String,
        peer_name: String,
        peer_public_udp_addr: Option<String>,
        peer_local_udp_addrs: Vec<String>,
        peer_local_tcp_addrs: Vec<String>,
        punch_timeout_ms: u32,
        relay_port: u16,
        #[serde(default, skip_serializing_if = "is_false")]
        same_account: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_auth_token: Option<String>,
    },
    RelayReady {
        session_token: String,
        role: String,
        peer_device_id: String,
        peer_name: String,
        relay_port: u16,
        reason: String,
        #[serde(default, skip_serializing_if = "is_false")]
        same_account: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_auth_token: Option<String>,
    },
    /// Extended STUN & TCP reflexive info sent to upgraded clients for 3-probe port-stride detection.
    StunEndpoints {
        stun_tertiary_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stun_alt_ip: Option<String>,
        #[serde(default)]
        observed_tcp_port: u16,
    },
    /// Smart multi-strategy NAT punch plan (sent when both peers advertise `NatCapabilities`).
    /// Supports Instant Relay + Background P2P Hot-Upgrade (`parallel_relay_ready = true`),
    /// RTT-synchronized launch (`punch_delay_ms`), Port Prediction, Birthday Spray, IPv6, and TCP Simultaneous Open.
    NatPunchPlan {
        session_token: String,
        role: String,
        peer_device_id: String,
        peer_name: String,
        #[serde(default)]
        strategy: PunchStrategy,
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        punch_delay_ms: u32,
        #[serde(default, skip_serializing_if = "is_false")]
        parallel_relay_ready: bool,
        relay_port: u16,
        punch_timeout_ms: u32,
        #[serde(default)]
        peer_nat_type: NatType,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_nat_port_delta: Option<i16>,
        #[serde(default, skip_serializing_if = "is_false")]
        peer_nat_port_random: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_public_udp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_public_udp_v6_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_public_tcp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peer_local_udp_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peer_local_tcp_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        same_account: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_auth_token: Option<String>,
    },
    /// Forwarded fresh trickle candidates from the paired peer mid-punch.
    PeerFreshCandidates {
        session_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_udp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_udp_v6_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_tcp_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat_port_delta: Option<i16>,
        #[serde(default, skip_serializing_if = "is_false")]
        nat_port_random: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        local_udp_addrs: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayHandshake {
    pub role: RelayRole,
    pub session_token: String,
}

impl RelayHandshake {
    pub fn parse(buf: &[u8; RELAY_HANDSHAKE_LEN]) -> Option<Self> {
        if buf[0..4] != RELAY_MAGIC || buf[4] != RELAY_VERSION {
            return None;
        }
        let role = RelayRole::from_u8(buf[5])?;
        let token = std::str::from_utf8(&buf[8..40]).ok()?.trim().to_string();
        if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self {
            role,
            session_token: token,
        })
    }

    pub fn encode(&self) -> [u8; RELAY_HANDSHAKE_LEN] {
        let mut out = [0u8; RELAY_HANDSHAKE_LEN];
        out[0..4].copy_from_slice(&RELAY_MAGIC);
        out[4] = RELAY_VERSION;
        out[5] = self.role as u8;
        let bytes = self.session_token.as_bytes();
        let copy_len = bytes.len().min(32);
        out[8..8 + copy_len].copy_from_slice(&bytes[..copy_len]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_handshake_matches_fixture() {
        let token = "0123456789abcdef0123456789abcdef".to_string();
        let host = RelayHandshake {
            role: RelayRole::Host,
            session_token: token.clone(),
        };
        let client = RelayHandshake {
            role: RelayRole::Client,
            session_token: token,
        };
        let host_enc = host.encode();
        let client_enc = client.encode();
        assert_eq!(&host_enc[0..8], &[b'N', b'Y', b'R', b'L', 1, 0, 0, 0]);
        assert_eq!(&client_enc[0..8], &[b'N', b'Y', b'R', b'L', 1, 1, 0, 0]);
        assert_eq!(RelayHandshake::parse(&host_enc), Some(host));
        assert_eq!(RelayHandshake::parse(&client_enc), Some(client));
    }
}
