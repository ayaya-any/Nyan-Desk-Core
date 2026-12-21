use crate::wire_codec::{
    WireError, WireReader, WireResult, WireWriter, MAX_PACKET_PAYLOAD_SIZE, MAX_STRING_BYTES,
};

/// NyanWire v2: Explicit little-endian UTF-8 binary protocol.
pub const PROTOCOL_VERSION: u32 = 2;
pub const DEFAULT_LISTEN_PORT: u16 = 19527;
pub const LAN_DISCOVERY_PORT: u16 = 45819;
pub const DEFAULT_SIGNAL_PORT: u16 = 19528;
pub const DEFAULT_STUN_PRIMARY_PORT: u16 = 19528;
pub const DEFAULT_STUN_SECONDARY_PORT: u16 = 19529;
pub const DEFAULT_RELAY_PORT: u16 = 19530;
pub const FILE_CHUNK_SIZE: usize = 64 * 1024;
pub const FRAME_MAGIC: u32 = 0x4E59_414E; // "NYAN"
pub const FRAME_HEADER_SIZE: usize = 10; // 4B magic BE + 2B type BE + 4B len BE

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum MsgType {
    // Handshake: ServerHello and ClientHello are plaintext (authenticated via ECDH + ECDSA identity + PBKDF2/HMAC);
    // AES-256-GCM is activated immediately after ClientHello so AuthResult is the first encrypted frame (s2c seq = 0).
    ServerHello = 0x0001,
    ClientHello = 0x0002,
    AuthResult = 0x0003,

    // Session Control (AES-256-GCM encrypted)
    Ping = 0x0100,
    Pong = 0x0101,
    SessionConfig = 0x0102,
    MonitorList = 0x0103,
    SwitchMonitor = 0x0104,
    RequestKeyframe = 0x0105,
    Disconnect = 0x0106,
    /// Optional backward-compatible receiver telemetry & frame ACK (27 bytes).
    NetworkFeedback = 0x0107,
    /// Optional backward-compatible codec & transport capability negotiation (12 bytes).
    CodecCapabilities = 0x0108,
    /// Optional seamless Relay -> P2P hot-upgrade boundary notification.
    PathUpgrade = 0x0109,

    // Media Streams
    VideoFrame = 0x0200,
    AudioFrame = 0x0201,
    /// Optional Hybrid 4:4:4 crisp still-frame refresh (same payload format as `VideoFrameMsg`).
    StillFrame = 0x0202,

    // Remote Input & Clipboard
    MouseEvent = 0x0300,
    KeyEvent = 0x0301,
    SpecialAction = 0x0302,
    ClipboardText = 0x0303,

    // Bidirectional File Transfer & Remote FS
    FileListRequest = 0x0400,
    FileListResponse = 0x0401,
    FileMkdirRequest = 0x0402,
    FileMkdirResponse = 0x0403,
    FileTransferOffer = 0x0410,
    FileTransferAccept = 0x0411,
    FileTransferChunk = 0x0412,
    FileTransferComplete = 0x0413,
    FileTransferCancel = 0x0414,
}

impl MsgType {
    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::ServerHello),
            0x0002 => Some(Self::ClientHello),
            0x0003 => Some(Self::AuthResult),
            0x0100 => Some(Self::Ping),
            0x0101 => Some(Self::Pong),
            0x0102 => Some(Self::SessionConfig),
            0x0103 => Some(Self::MonitorList),
            0x0104 => Some(Self::SwitchMonitor),
            0x0105 => Some(Self::RequestKeyframe),
            0x0106 => Some(Self::Disconnect),
            0x0107 => Some(Self::NetworkFeedback),
            0x0108 => Some(Self::CodecCapabilities),
            0x0109 => Some(Self::PathUpgrade),
            0x0200 => Some(Self::VideoFrame),
            0x0201 => Some(Self::AudioFrame),
            0x0202 => Some(Self::StillFrame),
            0x0300 => Some(Self::MouseEvent),
            0x0301 => Some(Self::KeyEvent),
            0x0302 => Some(Self::SpecialAction),
            0x0303 => Some(Self::ClipboardText),
            0x0400 => Some(Self::FileListRequest),
            0x0401 => Some(Self::FileListResponse),
            0x0402 => Some(Self::FileMkdirRequest),
            0x0403 => Some(Self::FileMkdirResponse),
            0x0410 => Some(Self::FileTransferOffer),
            0x0411 => Some(Self::FileTransferAccept),
            0x0412 => Some(Self::FileTransferChunk),
            0x0413 => Some(Self::FileTransferComplete),
            0x0414 => Some(Self::FileTransferCancel),
            _ => None,
        }
    }

    pub const fn priority(self) -> PacketPriority {
        match self {
            Self::ServerHello
            | Self::ClientHello
            | Self::AuthResult
            | Self::Ping
            | Self::Pong
            | Self::SessionConfig
            | Self::MonitorList
            | Self::SwitchMonitor
            | Self::RequestKeyframe
            | Self::Disconnect
            | Self::NetworkFeedback
            | Self::CodecCapabilities
            | Self::PathUpgrade
            | Self::MouseEvent
            | Self::KeyEvent
            | Self::SpecialAction => PacketPriority::Critical,

            Self::AudioFrame => PacketPriority::Audio,
            Self::VideoFrame | Self::StillFrame => PacketPriority::Video,

            Self::ClipboardText
            | Self::FileListRequest
            | Self::FileListResponse
            | Self::FileMkdirRequest
            | Self::FileMkdirResponse
            | Self::FileTransferOffer
            | Self::FileTransferAccept
            | Self::FileTransferChunk
            | Self::FileTransferComplete
            | Self::FileTransferCancel => PacketPriority::Bulk,
        }
    }
}

/// 4-tier strict priority scheduler (`Critical > Audio > Video > Bulk`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PacketPriority {
    Critical = 0,
    Audio = 1,
    Video = 2,
    Bulk = 3,
}

impl PacketPriority {
    pub const COUNT: usize = 4;

    pub const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum VideoCodecType {
    TileDelta = 0,
    #[default]
    H264 = 1,
    Hevc = 2,
    Av1 = 3,
}

impl VideoCodecType {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::H264,
            2 => Self::Hevc,
            3 => Self::Av1,
            _ => Self::TileDelta,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::TileDelta => "Tile-Delta",
            Self::H264 => "H.264",
            Self::Hevc => "H.265",
            Self::Av1 => "AV1",
        }
    }

    pub const fn cap_bit(self) -> u16 {
        match self {
            Self::TileDelta => CODEC_CAP_TILE_DELTA,
            Self::H264 => CODEC_CAP_H264,
            Self::Hevc => CODEC_CAP_HEVC,
            Self::Av1 => CODEC_CAP_AV1,
        }
    }
}

pub const CODEC_CAP_TILE_DELTA: u16 = 1 << 0;
pub const CODEC_CAP_H264: u16 = 1 << 1;
pub const CODEC_CAP_HEVC: u16 = 1 << 2;
pub const CODEC_CAP_AV1: u16 = 1 << 3;
pub const CODEC_CAP_HEVC_444: u16 = 1 << 4;
pub const CODEC_CAP_HYBRID_STILL: u16 = 1 << 5;
pub const CODEC_CAP_UDP_MEDIA_DATAGRAM: u16 = 1 << 6;

pub const CODEC_CAP_FLAG_AUTO_SELECT: u8 = 0x01;
pub const CODEC_CAP_FLAG_PREFER_444: u8 = 0x02;
pub const CODEC_CAP_FLAG_ENABLE_HYBRID_STILL: u8 = 0x04;
pub const CODEC_CAP_FLAG_ENABLE_UDP_FEC: u8 = 0x08;
/// Dynamic quality adjustment mode encoded in bits 4..5 of `CodecCapabilitiesMsg.flags`:
/// `0x00` = Balanced (default, backward compatible), `0x10` = LatencyFirst, `0x20` = Off (locked).
pub const CODEC_CAP_FLAG_DQ_MASK: u8 = 0x30;
pub const CODEC_CAP_FLAG_DQ_LATENCY_FIRST: u8 = 0x10;
pub const CODEC_CAP_FLAG_DQ_OFF: u8 = 0x20;

/// User-selectable dynamic quality regulation strategy under varying network conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum DynamicQualityMode {
    /// Dynamically lowers bitrate, QP/JPEG quality, and resolution on congestion while preserving readability.
    #[default]
    Balanced = 0,
    /// Aggressively lowers visual quality & resolution at early queuing delay to fiercely lock low latency and FPS.
    LatencyFirst = 1,
    /// Locks user-selected quality preset and 100% native resolution (disables dynamic resolution/quality degradation).
    Off = 2,
}

impl DynamicQualityMode {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::LatencyFirst,
            2 => Self::Off,
            _ => Self::Balanced,
        }
    }

    pub const fn to_cap_flags(self) -> u8 {
        match self {
            Self::Balanced => 0,
            Self::LatencyFirst => CODEC_CAP_FLAG_DQ_LATENCY_FIRST,
            Self::Off => CODEC_CAP_FLAG_DQ_OFF,
        }
    }

    pub const fn from_cap_flags(flags: u8) -> Self {
        match flags & CODEC_CAP_FLAG_DQ_MASK {
            CODEC_CAP_FLAG_DQ_LATENCY_FIRST => Self::LatencyFirst,
            CODEC_CAP_FLAG_DQ_OFF => Self::Off,
            _ => Self::Balanced,
        }
    }

    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Balanced => "均衡自适应",
            Self::LatencyFirst => "低延时优先",
            Self::Off => "关闭 (锁定原画)",
        }
    }
}

/// Optional codec & transport capability exchange (`MsgType::CodecCapabilities = 0x0108`, 12 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecCapabilitiesMsg {
    pub encode_caps: u16,
    pub decode_caps: u16,
    pub max_width: u16,
    pub max_height: u16,
    pub max_fps: u8,
    pub flags: u8,
    pub reserved: u16,
}

impl Default for CodecCapabilitiesMsg {
    fn default() -> Self {
        Self {
            encode_caps: CODEC_CAP_TILE_DELTA | CODEC_CAP_H264,
            decode_caps: CODEC_CAP_TILE_DELTA | CODEC_CAP_H264,
            max_width: 3840,
            max_height: 2160,
            max_fps: 120,
            flags: CODEC_CAP_FLAG_AUTO_SELECT
                | CODEC_CAP_FLAG_ENABLE_HYBRID_STILL
                | CODEC_CAP_FLAG_ENABLE_UDP_FEC,
            reserved: 0,
        }
    }
}

/// Deterministic codec selection across all platforms:
/// - When `auto_select` is true: prefers `AV1 > HEVC > H.264 > Tile-Delta` within `host_encode_caps & client_decode_caps`.
/// - When `auto_select` is false: honors `requested` if mutually supported, otherwise falls back down `AV1 > HEVC > H.264 > Tile-Delta`.
pub const fn negotiate_video_codec(
    host_encode_caps: u16,
    client_decode_caps: u16,
    requested: VideoCodecType,
    auto_select: bool,
) -> VideoCodecType {
    negotiate_video_codec_for_fps(host_encode_caps, client_decode_caps, requested, auto_select, 60)
}

/// Frame-rate-aware codec negotiation:
/// - At high refresh rates (`target_fps >= 90`) under `auto_select`: prefers `HEVC > H.264 > AV1 > Tile-Delta`
///   because HEVC hardware encoders reliably sustain 120+ FPS at 1080p/2K whereas mid-range AV1 HW encoders
///   often top out around 48–60 FPS.
/// - At `target_fps < 90` under `auto_select`: prefers `AV1 > HEVC > H.264 > Tile-Delta` for best compression.
/// - When `auto_select` is false, explicit user codec choice is always honored if mutually supported.
pub const fn negotiate_video_codec_for_fps(
    host_encode_caps: u16,
    client_decode_caps: u16,
    requested: VideoCodecType,
    auto_select: bool,
    target_fps: u8,
) -> VideoCodecType {
    let common = host_encode_caps & client_decode_caps;
    if !auto_select && (common & requested.cap_bit()) != 0 {
        return requested;
    }
    if target_fps >= 90 {
        if (common & CODEC_CAP_HEVC) != 0 {
            VideoCodecType::Hevc
        } else if (common & CODEC_CAP_H264) != 0 {
            VideoCodecType::H264
        } else if (common & CODEC_CAP_AV1) != 0 {
            VideoCodecType::Av1
        } else {
            VideoCodecType::TileDelta
        }
    } else if (common & CODEC_CAP_AV1) != 0 {
        VideoCodecType::Av1
    } else if (common & CODEC_CAP_HEVC) != 0 {
        VideoCodecType::Hevc
    } else if (common & CODEC_CAP_H264) != 0 {
        VideoCodecType::H264
    } else {
        VideoCodecType::TileDelta
    }
}

pub fn serialize_codec_capabilities(msg: &CodecCapabilitiesMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(12);
    w.write_u16(msg.encode_caps)
        .write_u16(msg.decode_caps)
        .write_u16(msg.max_width)
        .write_u16(msg.max_height)
        .write_u8(msg.max_fps)
        .write_u8(msg.flags)
        .write_u16(msg.reserved);
    w.finish()
}

pub fn deserialize_codec_capabilities(data: &[u8]) -> WireResult<CodecCapabilitiesMsg> {
    let mut r = WireReader::new(data);
    Ok(CodecCapabilitiesMsg {
        encode_caps: r.read_u16()?,
        decode_caps: r.read_u16()?,
        max_width: r.read_u16()?,
        max_height: r.read_u16()?,
        max_fps: r.read_u8()?,
        flags: r.read_u8()?,
        reserved: if r.remaining() >= 2 { r.read_u16()? } else { 0 },
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum AudioCodecType {
    PcmS16 = 0,
    ImaAdpcm = 1,
    #[default]
    Opus = 2,
}

impl AudioCodecType {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::PcmS16,
            2 => Self::Opus,
            _ => Self::ImaAdpcm,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::PcmS16 => "PCM",
            Self::ImaAdpcm => "IMA-ADPCM",
            Self::Opus => "Opus",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum QualityPreset {
    Smooth = 0,
    #[default]
    Balanced = 1,
    High = 2,
    Ultra = 3,
}

impl QualityPreset {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Smooth,
            2 => Self::High,
            3 => Self::Ultra,
            _ => Self::Balanced,
        }
    }

    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Smooth => "流畅",
            Self::Balanced => "均衡",
            Self::High => "高清",
            Self::Ultra => "超清",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MouseAction {
    Move = 0,
    LeftDown = 1,
    LeftUp = 2,
    RightDown = 3,
    RightUp = 4,
    MiddleDown = 5,
    MiddleUp = 6,
    X1Down = 7,
    X1Up = 8,
    X2Down = 9,
    X2Up = 10,
    WheelVertical = 11,
    WheelHorizontal = 12,
}

impl MouseAction {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Move),
            1 => Some(Self::LeftDown),
            2 => Some(Self::LeftUp),
            3 => Some(Self::RightDown),
            4 => Some(Self::RightUp),
            5 => Some(Self::MiddleDown),
            6 => Some(Self::MiddleUp),
            7 => Some(Self::X1Down),
            8 => Some(Self::X1Up),
            9 => Some(Self::X2Down),
            10 => Some(Self::X2Up),
            11 => Some(Self::WheelVertical),
            12 => Some(Self::WheelHorizontal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SpecialKeyAction {
    CtrlAltDel = 0,
    TaskManager = 1,
    LockWorkstation = 2,
    ShowDesktop = 3,
    AltTab = 4,
}

impl SpecialKeyAction {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::CtrlAltDel),
            1 => Some(Self::TaskManager),
            2 => Some(Self::LockWorkstation),
            3 => Some(Self::ShowDesktop),
            4 => Some(Self::AltTab),
            _ => None,
        }
    }
}

pub const FEEDBACK_FLAG_NEED_KEYFRAME: u8 = 0x01;
pub const FEEDBACK_FLAG_DECODER_SLOW: u8 = 0x02;
pub const FEEDBACK_FLAG_CONGESTED: u8 = 0x04;

#[derive(Debug, Clone, PartialEq)]
pub struct MonitorInfo {
    pub index: i32,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub is_primary: bool,
    pub dpi_scale: f32,
}

impl Default for MonitorInfo {
    fn default() -> Self {
        Self {
            index: 0,
            name: String::new(),
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            is_primary: false,
            dpi_scale: 1.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionPermissions {
    pub allow_input: bool,
    pub allow_clipboard: bool,
    pub allow_file_transfer: bool,
    pub allow_audio: bool,
}

impl Default for SessionPermissions {
    fn default() -> Self {
        Self {
            allow_input: true,
            allow_clipboard: true,
            allow_file_transfer: true,
            allow_audio: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHelloMsg {
    pub protocol_version: u32,
    pub host_name: String,
    pub device_id: String,
    pub server_ecdh_pub_key: Vec<u8>,
    pub server_nonce: Vec<u8>,
    pub unattended_salt: Vec<u8>,
    pub has_unattended_password: bool,
    pub identity_pub_key: Vec<u8>,
    pub identity_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloMsg {
    pub protocol_version: u32,
    pub client_name: String,
    pub device_id: String,
    pub client_ecdh_pub_key: Vec<u8>,
    pub client_nonce: Vec<u8>,
    pub temp_password_proof: Vec<u8>,
    pub unattended_proof: Vec<u8>,
    pub same_account_proof: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuthResultMsg {
    pub accepted: bool,
    pub error_message: String,
    pub permissions: SessionPermissions,
    pub monitors: Vec<MonitorInfo>,
    pub active_monitor: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConfigMsg {
    pub preferred_codec: VideoCodecType,
    pub quality: QualityPreset,
    pub target_fps: u8,
    pub audio_enabled: bool,
    pub clipboard_enabled: bool,
    pub preferred_audio_codec: AudioCodecType,
}

impl Default for SessionConfigMsg {
    fn default() -> Self {
        Self {
            preferred_codec: VideoCodecType::H264,
            quality: QualityPreset::Balanced,
            target_fps: 30,
            audio_enabled: true,
            clipboard_enabled: true,
            preferred_audio_codec: AudioCodecType::Opus,
        }
    }
}

/// Compact 27-byte closed-loop receiver telemetry & frame ACK (`MsgType::NetworkFeedback = 0x0107`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkFeedbackMsg {
    pub last_received_frame_id: u64,
    pub last_frame_timestamp_ms: i64,
    pub recv_bitrate_bps: u32,
    pub decoded_fps_x10: u16,
    pub rtt_ms: u16,
    pub decode_time_ms: u16,
    pub flags: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoFrameMsg {
    pub frame_id: u64,
    pub timestamp_ms: i64,
    pub codec: VideoCodecType,
    pub width: u16,
    pub height: u16,
    pub monitor_index: i32,
    pub is_key_frame: bool,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioFrameMsg {
    pub seq: u64,
    pub sample_rate: u32,
    pub channels: u8,
    pub codec: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MouseEventMsg {
    pub action: MouseAction,
    pub norm_x: f64,
    pub norm_y: f64,
    pub wheel_delta: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEventMsg {
    pub virtual_key: u32,
    pub scan_code: u16,
    pub is_down: bool,
    pub is_extended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFileEntry {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size: i64,
    pub modified_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileListResponseMsg {
    pub request_id: u32,
    pub current_path: String,
    pub parent_path: String,
    pub ok: bool,
    pub error: String,
    pub entries: Vec<RemoteFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransferOfferMsg {
    pub transfer_id: u32,
    pub is_download_request: bool,
    pub remote_path: String,
    pub file_name: String,
    pub file_size: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransferAcceptMsg {
    pub transfer_id: u32,
    pub accepted: bool,
    pub resolved_path: String,
    pub file_size: i64,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransferChunkMsg {
    pub transfer_id: u32,
    pub offset: i64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransferCompleteMsg {
    pub transfer_id: u32,
    pub ok: bool,
    pub sha256: Vec<u8>,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransferCancelMsg {
    pub transfer_id: u32,
    pub reason: String,
}

fn write_monitor(w: &mut WireWriter, m: &MonitorInfo) {
    w.write_i32(m.index)
        .write_str(&m.name)
        .write_i32(m.x)
        .write_i32(m.y)
        .write_i32(m.width)
        .write_i32(m.height)
        .write_bool(m.is_primary)
        .write_f32(m.dpi_scale);
}

fn read_monitor(r: &mut WireReader<'_>) -> WireResult<MonitorInfo> {
    Ok(MonitorInfo {
        index: r.read_i32()?,
        name: r.read_string(MAX_STRING_BYTES)?,
        x: r.read_i32()?,
        y: r.read_i32()?,
        width: r.read_i32()?,
        height: r.read_i32()?,
        is_primary: r.read_bool()?,
        dpi_scale: r.read_f32()?,
    })
}

pub fn serialize_server_hello(msg: &ServerHelloMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(320);
    w.write_u32(msg.protocol_version)
        .write_str(&msg.host_name)
        .write_str(&msg.device_id)
        .write_bytes(&msg.server_ecdh_pub_key)
        .write_bytes(&msg.server_nonce)
        .write_bytes(&msg.unattended_salt)
        .write_bool(msg.has_unattended_password)
        .write_bytes(&msg.identity_pub_key)
        .write_bytes(&msg.identity_signature);
    w.finish()
}

pub fn deserialize_server_hello(data: &[u8]) -> WireResult<ServerHelloMsg> {
    let mut r = WireReader::new(data);
    Ok(ServerHelloMsg {
        protocol_version: r.read_u32()?,
        host_name: r.read_string(MAX_STRING_BYTES)?,
        device_id: r.read_string(MAX_STRING_BYTES)?,
        server_ecdh_pub_key: r.read_bytes(128)?,
        server_nonce: r.read_bytes(128)?,
        unattended_salt: r.read_bytes(128)?,
        has_unattended_password: r.read_bool()?,
        identity_pub_key: r.read_bytes(128)?,
        identity_signature: r.read_bytes(128)?,
    })
}

pub fn serialize_client_hello(msg: &ClientHelloMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(296);
    w.write_u32(msg.protocol_version)
        .write_str(&msg.client_name)
        .write_str(&msg.device_id)
        .write_bytes(&msg.client_ecdh_pub_key)
        .write_bytes(&msg.client_nonce)
        .write_bytes(&msg.temp_password_proof)
        .write_bytes(&msg.unattended_proof);
    if !msg.same_account_proof.is_empty() {
        w.write_bytes(&msg.same_account_proof);
    }
    w.finish()
}

pub fn deserialize_client_hello(data: &[u8]) -> WireResult<ClientHelloMsg> {
    let mut r = WireReader::new(data);
    let protocol_version = r.read_u32()?;
    let client_name = r.read_string(MAX_STRING_BYTES)?;
    let device_id = r.read_string(MAX_STRING_BYTES)?;
    let client_ecdh_pub_key = r.read_bytes(128)?;
    let client_nonce = r.read_bytes(128)?;
    let temp_password_proof = r.read_bytes(128)?;
    let unattended_proof = r.read_bytes(128)?;
    let same_account_proof = if r.remaining() >= 4 {
        r.read_bytes(128)?
    } else {
        Vec::new()
    };
    Ok(ClientHelloMsg {
        protocol_version,
        client_name,
        device_id,
        client_ecdh_pub_key,
        client_nonce,
        temp_password_proof,
        unattended_proof,
        same_account_proof,
    })
}

pub fn serialize_auth_result(msg: &AuthResultMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(128 + msg.monitors.len() * 64);
    w.write_bool(msg.accepted)
        .write_str(&msg.error_message)
        .write_bool(msg.permissions.allow_input)
        .write_bool(msg.permissions.allow_clipboard)
        .write_bool(msg.permissions.allow_file_transfer)
        .write_bool(msg.permissions.allow_audio)
        .write_i32(msg.active_monitor)
        .write_u32(msg.monitors.len() as u32);
    for m in &msg.monitors {
        write_monitor(&mut w, m);
    }
    w.finish()
}

pub fn deserialize_auth_result(data: &[u8]) -> WireResult<AuthResultMsg> {
    let mut r = WireReader::new(data);
    let accepted = r.read_bool()?;
    let error_message = r.read_string(MAX_STRING_BYTES)?;
    let permissions = SessionPermissions {
        allow_input: r.read_bool()?,
        allow_clipboard: r.read_bool()?,
        allow_file_transfer: r.read_bool()?,
        allow_audio: r.read_bool()?,
    };
    let active_monitor = r.read_i32()?;
    let count = r.read_u32()?;
    if count > 32 {
        return Err(WireError::LengthExceeded {
            len: count,
            max: 32,
        });
    }
    let mut monitors = Vec::with_capacity(count as usize);
    for _ in 0..count {
        monitors.push(read_monitor(&mut r)?);
    }
    Ok(AuthResultMsg {
        accepted,
        error_message,
        permissions,
        monitors,
        active_monitor,
    })
}

pub fn serialize_session_config(msg: &SessionConfigMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(6);
    w.write_u8(msg.preferred_codec as u8)
        .write_u8(msg.quality as u8)
        .write_u8(msg.target_fps)
        .write_bool(msg.audio_enabled)
        .write_bool(msg.clipboard_enabled)
        .write_u8(msg.preferred_audio_codec as u8);
    w.finish()
}

pub fn deserialize_session_config(data: &[u8]) -> WireResult<SessionConfigMsg> {
    let mut r = WireReader::new(data);
    let preferred_codec = VideoCodecType::from_u8(r.read_u8()?);
    let quality = QualityPreset::from_u8(r.read_u8()?);
    let target_fps = r.read_u8()?;
    let audio_enabled = r.read_bool()?;
    let clipboard_enabled = r.read_bool()?;
    let preferred_audio_codec = if r.remaining() >= 1 {
        AudioCodecType::from_u8(r.read_u8()?)
    } else {
        AudioCodecType::ImaAdpcm
    };
    Ok(SessionConfigMsg {
        preferred_codec,
        quality,
        target_fps,
        audio_enabled,
        clipboard_enabled,
        preferred_audio_codec,
    })
}

pub fn serialize_monitor_list(monitors: &[MonitorInfo], active_index: i32) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(32 + monitors.len() * 64);
    w.write_i32(active_index).write_u32(monitors.len() as u32);
    for m in monitors {
        write_monitor(&mut w, m);
    }
    w.finish()
}

pub fn deserialize_monitor_list(data: &[u8]) -> WireResult<(Vec<MonitorInfo>, i32)> {
    let mut r = WireReader::new(data);
    let active_index = r.read_i32()?;
    let count = r.read_u32()?;
    if count > 32 {
        return Err(WireError::LengthExceeded {
            len: count,
            max: 32,
        });
    }
    let mut monitors = Vec::with_capacity(count as usize);
    for _ in 0..count {
        monitors.push(read_monitor(&mut r)?);
    }
    Ok((monitors, active_index))
}

pub fn serialize_video_frame(msg: &VideoFrameMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(32 + msg.payload.len());
    w.write_u64(msg.frame_id)
        .write_i64(msg.timestamp_ms)
        .write_u8(msg.codec as u8)
        .write_u16(msg.width)
        .write_u16(msg.height)
        .write_i32(msg.monitor_index)
        .write_bool(msg.is_key_frame)
        .write_bytes(&msg.payload);
    w.finish()
}

pub fn deserialize_video_frame(data: &[u8]) -> WireResult<VideoFrameMsg> {
    let mut r = WireReader::new(data);
    Ok(VideoFrameMsg {
        frame_id: r.read_u64()?,
        timestamp_ms: r.read_i64()?,
        codec: VideoCodecType::from_u8(r.read_u8()?),
        width: r.read_u16()?,
        height: r.read_u16()?,
        monitor_index: r.read_i32()?,
        is_key_frame: r.read_bool()?,
        payload: r.read_bytes(MAX_PACKET_PAYLOAD_SIZE)?,
    })
}

/// Fast zero-copy check of the `is_key_frame` byte in a serialized `VideoFrameMsg` payload.
#[inline]
pub fn serialized_video_frame_is_key(payload: &[u8]) -> bool {
    payload.len() > 25 && payload[25] != 0
}

pub fn serialize_audio_frame(msg: &AudioFrameMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(24 + msg.payload.len());
    w.write_u64(msg.seq)
        .write_u32(msg.sample_rate)
        .write_u8(msg.channels)
        .write_u8(msg.codec)
        .write_bytes(&msg.payload);
    w.finish()
}

pub fn deserialize_audio_frame(data: &[u8]) -> WireResult<AudioFrameMsg> {
    let mut r = WireReader::new(data);
    Ok(AudioFrameMsg {
        seq: r.read_u64()?,
        sample_rate: r.read_u32()?,
        channels: r.read_u8()?,
        codec: r.read_u8()?,
        payload: r.read_bytes(2 * 1024 * 1024)?,
    })
}

pub fn serialize_mouse_event(msg: &MouseEventMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(21);
    w.write_u8(msg.action as u8)
        .write_f64(msg.norm_x)
        .write_f64(msg.norm_y)
        .write_i32(msg.wheel_delta);
    w.finish()
}

pub fn deserialize_mouse_event(data: &[u8]) -> WireResult<MouseEventMsg> {
    let mut r = WireReader::new(data);
    let raw_action = r.read_u8()?;
    let action = MouseAction::from_u8(raw_action).ok_or(WireError::InvalidEnum {
        kind: "MouseAction",
        value: raw_action as u32,
    })?;
    Ok(MouseEventMsg {
        action,
        norm_x: r.read_f64()?,
        norm_y: r.read_f64()?,
        wheel_delta: r.read_i32()?,
    })
}

/// Fast check for whether a serialized `MouseEventMsg` is a `MouseAction::Move`.
#[inline]
pub fn serialized_mouse_event_is_move(payload: &[u8]) -> bool {
    !payload.is_empty() && payload[0] == MouseAction::Move as u8
}

pub fn serialize_key_event(msg: &KeyEventMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(8);
    w.write_u32(msg.virtual_key)
        .write_u16(msg.scan_code)
        .write_bool(msg.is_down)
        .write_bool(msg.is_extended);
    w.finish()
}

pub fn deserialize_key_event(data: &[u8]) -> WireResult<KeyEventMsg> {
    let mut r = WireReader::new(data);
    Ok(KeyEventMsg {
        virtual_key: r.read_u32()?,
        scan_code: r.read_u16()?,
        is_down: r.read_bool()?,
        is_extended: r.read_bool()?,
    })
}

pub fn serialize_ping_payload(timestamp_ms: i64, last_rtt_ms: u32) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(12);
    w.write_i64(timestamp_ms).write_u32(last_rtt_ms);
    w.finish()
}

pub fn deserialize_ping_payload(data: &[u8]) -> WireResult<(i64, u32)> {
    let mut r = WireReader::new(data);
    let ts = r.read_i64()?;
    let last_rtt = if r.remaining() >= 4 { r.read_u32()? } else { 0 };
    Ok((ts, last_rtt))
}

pub fn serialize_network_feedback(msg: &NetworkFeedbackMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(27);
    w.write_u64(msg.last_received_frame_id)
        .write_i64(msg.last_frame_timestamp_ms)
        .write_u32(msg.recv_bitrate_bps)
        .write_u16(msg.decoded_fps_x10)
        .write_u16(msg.rtt_ms)
        .write_u16(msg.decode_time_ms)
        .write_u8(msg.flags);
    w.finish()
}

pub fn deserialize_network_feedback(data: &[u8]) -> WireResult<NetworkFeedbackMsg> {
    let mut r = WireReader::new(data);
    Ok(NetworkFeedbackMsg {
        last_received_frame_id: r.read_u64()?,
        last_frame_timestamp_ms: r.read_i64()?,
        recv_bitrate_bps: r.read_u32()?,
        decoded_fps_x10: r.read_u16()?,
        rtt_ms: r.read_u16()?,
        decode_time_ms: r.read_u16()?,
        flags: r.read_u8()?,
    })
}

pub fn serialize_switch_monitor(monitor_index: i32) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(4);
    w.write_i32(monitor_index);
    w.finish()
}

pub fn deserialize_switch_monitor(data: &[u8]) -> WireResult<i32> {
    WireReader::new(data).read_i32()
}

pub fn serialize_special_action(action: SpecialKeyAction) -> Vec<u8> {
    vec![action as u8]
}

pub fn deserialize_special_action(data: &[u8]) -> WireResult<SpecialKeyAction> {
    let raw = WireReader::new(data).read_u8()?;
    SpecialKeyAction::from_u8(raw).ok_or(WireError::InvalidEnum {
        kind: "SpecialKeyAction",
        value: raw as u32,
    })
}

pub fn serialize_file_list_request(request_id: u32, remote_path: &str) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(16 + remote_path.len());
    w.write_u32(request_id).write_str(remote_path);
    w.finish()
}

pub fn deserialize_file_list_request(data: &[u8]) -> WireResult<(u32, String)> {
    let mut r = WireReader::new(data);
    Ok((r.read_u32()?, r.read_string(MAX_STRING_BYTES)?))
}

pub fn serialize_file_list_response(msg: &FileListResponseMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(128 + msg.entries.len() * 64);
    w.write_u32(msg.request_id)
        .write_str(&msg.current_path)
        .write_str(&msg.parent_path)
        .write_bool(msg.ok)
        .write_str(&msg.error)
        .write_u32(msg.entries.len() as u32);
    for e in &msg.entries {
        w.write_str(&e.name)
            .write_str(&e.full_path)
            .write_bool(e.is_dir)
            .write_i64(e.size)
            .write_i64(e.modified_secs);
    }
    w.finish()
}

pub fn deserialize_file_list_response(data: &[u8]) -> WireResult<FileListResponseMsg> {
    let mut r = WireReader::new(data);
    let request_id = r.read_u32()?;
    let current_path = r.read_string(MAX_STRING_BYTES)?;
    let parent_path = r.read_string(MAX_STRING_BYTES)?;
    let ok = r.read_bool()?;
    let error = r.read_string(MAX_STRING_BYTES)?;
    let count = r.read_u32()?;
    if count > 200_000 {
        return Err(WireError::LengthExceeded {
            len: count,
            max: 200_000,
        });
    }
    let mut entries = Vec::with_capacity(count as usize);
    for _ in 0..count {
        entries.push(RemoteFileEntry {
            name: r.read_string(MAX_STRING_BYTES)?,
            full_path: r.read_string(MAX_STRING_BYTES)?,
            is_dir: r.read_bool()?,
            size: r.read_i64()?,
            modified_secs: r.read_i64()?,
        });
    }
    Ok(FileListResponseMsg {
        request_id,
        current_path,
        parent_path,
        ok,
        error,
        entries,
    })
}

pub fn serialize_file_mkdir_request(request_id: u32, parent_path: &str, folder_name: &str) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(16 + parent_path.len() + folder_name.len());
    w.write_u32(request_id)
        .write_str(parent_path)
        .write_str(folder_name);
    w.finish()
}

pub fn deserialize_file_mkdir_request(data: &[u8]) -> WireResult<(u32, String, String)> {
    let mut r = WireReader::new(data);
    Ok((
        r.read_u32()?,
        r.read_string(MAX_STRING_BYTES)?,
        r.read_string(MAX_STRING_BYTES)?,
    ))
}

pub fn serialize_file_mkdir_response(request_id: u32, ok: bool, error: &str) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(16 + error.len());
    w.write_u32(request_id).write_bool(ok).write_str(error);
    w.finish()
}

pub fn deserialize_file_mkdir_response(data: &[u8]) -> WireResult<(u32, bool, String)> {
    let mut r = WireReader::new(data);
    Ok((
        r.read_u32()?,
        r.read_bool()?,
        r.read_string(MAX_STRING_BYTES)?,
    ))
}

pub fn serialize_file_transfer_offer(msg: &FileTransferOfferMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(128);
    w.write_u32(msg.transfer_id)
        .write_bool(msg.is_download_request)
        .write_str(&msg.remote_path)
        .write_str(&msg.file_name)
        .write_i64(msg.file_size);
    w.finish()
}

pub fn deserialize_file_transfer_offer(data: &[u8]) -> WireResult<FileTransferOfferMsg> {
    let mut r = WireReader::new(data);
    Ok(FileTransferOfferMsg {
        transfer_id: r.read_u32()?,
        is_download_request: r.read_bool()?,
        remote_path: r.read_string(MAX_STRING_BYTES)?,
        file_name: r.read_string(MAX_STRING_BYTES)?,
        file_size: r.read_i64()?,
    })
}

pub fn serialize_file_transfer_accept(msg: &FileTransferAcceptMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(128);
    w.write_u32(msg.transfer_id)
        .write_bool(msg.accepted)
        .write_str(&msg.resolved_path)
        .write_i64(msg.file_size)
        .write_str(&msg.error);
    w.finish()
}

pub fn deserialize_file_transfer_accept(data: &[u8]) -> WireResult<FileTransferAcceptMsg> {
    let mut r = WireReader::new(data);
    Ok(FileTransferAcceptMsg {
        transfer_id: r.read_u32()?,
        accepted: r.read_bool()?,
        resolved_path: r.read_string(MAX_STRING_BYTES)?,
        file_size: r.read_i64()?,
        error: r.read_string(MAX_STRING_BYTES)?,
    })
}

pub fn serialize_file_transfer_chunk(msg: &FileTransferChunkMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(24 + msg.data.len());
    w.write_u32(msg.transfer_id)
        .write_i64(msg.offset)
        .write_bytes(&msg.data);
    w.finish()
}

pub fn deserialize_file_transfer_chunk(data: &[u8]) -> WireResult<FileTransferChunkMsg> {
    let mut r = WireReader::new(data);
    Ok(FileTransferChunkMsg {
        transfer_id: r.read_u32()?,
        offset: r.read_i64()?,
        data: r.read_bytes(MAX_PACKET_PAYLOAD_SIZE)?,
    })
}

pub fn serialize_file_transfer_complete(msg: &FileTransferCompleteMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(128);
    w.write_u32(msg.transfer_id)
        .write_bool(msg.ok)
        .write_bytes(&msg.sha256)
        .write_str(&msg.error);
    w.finish()
}

pub fn deserialize_file_transfer_complete(data: &[u8]) -> WireResult<FileTransferCompleteMsg> {
    let mut r = WireReader::new(data);
    Ok(FileTransferCompleteMsg {
        transfer_id: r.read_u32()?,
        ok: r.read_bool()?,
        sha256: r.read_bytes(128)?,
        error: r.read_string(MAX_STRING_BYTES)?,
    })
}

pub fn serialize_file_transfer_cancel(msg: &FileTransferCancelMsg) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(64);
    w.write_u32(msg.transfer_id).write_str(&msg.reason);
    w.finish()
}

pub fn deserialize_file_transfer_cancel(data: &[u8]) -> WireResult<FileTransferCancelMsg> {
    let mut r = WireReader::new(data);
    Ok(FileTransferCancelMsg {
        transfer_id: r.read_u32()?,
        reason: r.read_string(MAX_STRING_BYTES)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn session_config_matches_protocol_v2_fixture() {
        let cfg = SessionConfigMsg {
            preferred_codec: VideoCodecType::H264,
            quality: QualityPreset::Ultra,
            target_fps: 45,
            audio_enabled: false,
            clipboard_enabled: true,
            preferred_audio_codec: AudioCodecType::Opus,
        };
        let expected = hex_decode("01032d000102");
        assert_eq!(serialize_session_config(&cfg), expected);
        assert_eq!(deserialize_session_config(&expected).unwrap(), cfg);

        let legacy = hex_decode("01032d0001");
        let decoded_legacy = deserialize_session_config(&legacy).unwrap();
        assert_eq!(decoded_legacy.target_fps, 45);
        assert_eq!(decoded_legacy.preferred_audio_codec, AudioCodecType::ImaAdpcm);
    }

    #[test]
    fn file_mkdir_matches_protocol_v2_fixture() {
        let bytes = serialize_file_mkdir_request(0xfeed_c0de, "C:/", "猫🐾");
        assert_eq!(
            bytes,
            hex_decode("dec0edfe03000000433a2f07000000e78cabf09f90be")
        );
        let (id, parent, folder) = deserialize_file_mkdir_request(&bytes).unwrap();
        assert_eq!(id, 0xfeed_c0de);
        assert_eq!(parent, "C:/");
        assert_eq!(folder, "猫🐾");
    }

    #[test]
    fn network_feedback_round_trip_is_27_bytes() {
        let msg = NetworkFeedbackMsg {
            last_received_frame_id: 987_654_321,
            last_frame_timestamp_ms: 1_765_000_123_456,
            recv_bitrate_bps: 1_250_000,
            decoded_fps_x10: 595,
            rtt_ms: 42,
            decode_time_ms: 4,
            flags: FEEDBACK_FLAG_CONGESTED | FEEDBACK_FLAG_DECODER_SLOW,
        };
        let raw = serialize_network_feedback(&msg);
        assert_eq!(raw.len(), 27);
        assert_eq!(deserialize_network_feedback(&raw).unwrap(), msg);
        assert_eq!(MsgType::NetworkFeedback.priority(), PacketPriority::Critical);
    }

    #[test]
    fn priority_tiers_enforce_strict_qos() {
        assert!(MsgType::MouseEvent.priority() < MsgType::AudioFrame.priority());
        assert!(MsgType::AudioFrame.priority() < MsgType::VideoFrame.priority());
        assert!(MsgType::VideoFrame.priority() < MsgType::FileTransferChunk.priority());
        assert!(MsgType::VideoFrame.priority() < MsgType::ClipboardText.priority());
    }

    #[test]
    fn video_frame_key_flag_offset_matches_serializer() {
        let key_vf = VideoFrameMsg {
            frame_id: 1,
            timestamp_ms: 100,
            codec: VideoCodecType::H264,
            width: 1920,
            height: 1080,
            monitor_index: 0,
            is_key_frame: true,
            payload: vec![0, 0, 0, 1, 0x67],
        };
        let p_vf = VideoFrameMsg {
            is_key_frame: false,
            ..key_vf.clone()
        };
        assert!(serialized_video_frame_is_key(&serialize_video_frame(&key_vf)));
        assert!(!serialized_video_frame_is_key(&serialize_video_frame(&p_vf)));
    }

    #[test]
    fn codec_capabilities_and_negotiation_contract() {
        let caps = CodecCapabilitiesMsg {
            encode_caps: CODEC_CAP_TILE_DELTA | CODEC_CAP_H264 | CODEC_CAP_HEVC | CODEC_CAP_AV1 | CODEC_CAP_HEVC_444,
            decode_caps: CODEC_CAP_TILE_DELTA | CODEC_CAP_H264 | CODEC_CAP_HEVC | CODEC_CAP_HYBRID_STILL | CODEC_CAP_UDP_MEDIA_DATAGRAM,
            max_width: 3840,
            max_height: 2160,
            max_fps: 120,
            flags: CODEC_CAP_FLAG_AUTO_SELECT | CODEC_CAP_FLAG_ENABLE_HYBRID_STILL | CODEC_CAP_FLAG_ENABLE_UDP_FEC,
            reserved: 0,
        };
        let raw = serialize_codec_capabilities(&caps);
        assert_eq!(raw.len(), 12);
        assert_eq!(deserialize_codec_capabilities(&raw).unwrap(), caps);
        assert_eq!(MsgType::CodecCapabilities.priority(), PacketPriority::Critical);
        assert_eq!(MsgType::StillFrame.priority(), PacketPriority::Video);

        // Auto negotiation chooses highest common codec (AV1 > HEVC > H264 > TileDelta)
        assert_eq!(
            negotiate_video_codec(caps.encode_caps, caps.decode_caps, VideoCodecType::H264, true),
            VideoCodecType::Hevc
        );
        assert_eq!(
            negotiate_video_codec(
                caps.encode_caps,
                caps.decode_caps | CODEC_CAP_AV1,
                VideoCodecType::H264,
                true
            ),
            VideoCodecType::Av1
        );
        // At 90/120 FPS, auto negotiation prefers HEVC over AV1 to guarantee 120+ FPS HW throughput
        assert_eq!(
            negotiate_video_codec_for_fps(
                caps.encode_caps,
                caps.decode_caps | CODEC_CAP_AV1,
                VideoCodecType::H264,
                true,
                120
            ),
            VideoCodecType::Hevc
        );
        // Explicit AV1 choice at 120 FPS is still respected when auto_select = false
        assert_eq!(
            negotiate_video_codec_for_fps(
                caps.encode_caps,
                caps.decode_caps | CODEC_CAP_AV1,
                VideoCodecType::Av1,
                false,
                120
            ),
            VideoCodecType::Av1
        );
        // Manual preference respected if mutually supported, falls back gracefully if unsupported
        assert_eq!(
            negotiate_video_codec(caps.encode_caps, caps.decode_caps, VideoCodecType::H264, false),
            VideoCodecType::H264
        );
        assert_eq!(
            negotiate_video_codec(caps.encode_caps, caps.decode_caps, VideoCodecType::Av1, false),
            VideoCodecType::Hevc
        );
        // DynamicQualityMode wire flags (default 0 -> Balanced, backward compatible)
        assert_eq!(DynamicQualityMode::from_cap_flags(0), DynamicQualityMode::Balanced);
        assert_eq!(
            DynamicQualityMode::from_cap_flags(
                CODEC_CAP_FLAG_AUTO_SELECT | DynamicQualityMode::LatencyFirst.to_cap_flags()
            ),
            DynamicQualityMode::LatencyFirst
        );
        assert_eq!(
            DynamicQualityMode::from_cap_flags(
                CODEC_CAP_FLAG_AUTO_SELECT | DynamicQualityMode::Off.to_cap_flags()
            ),
            DynamicQualityMode::Off
        );
    }
}
