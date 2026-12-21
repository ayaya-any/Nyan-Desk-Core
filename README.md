# Nyan-Desk-Core

基于 **Rust** 构建的 **Nyan-Desk** 跨平台共享核心库（Cargo Workspace），统一实现 NyanWire v2 二进制协议、端到端加密、低延迟音视频编解码、自适应弱网传输与多策略 NAT 穿透引擎，供 Windows 桌面端（`Nyan-Desk`）、信令/中继服务端（`Nyan-Desk-Service`）与 Android 控制端（`Nyan-Desk-android`）共享。

## Workspace Crates

| Crate | 路径 | 职责说明 |
| --- | --- | --- |
| `nyan-wire` | `crates/nyan-wire` | **NyanWire v2** 小端 UTF-8 二进制协议（`NYAN` 帧格式、握手/音视频/键鼠/文件传输/遥测消息编解码）、`Nyan-Desk-Service` JSON 信令协议、中继握手与局域网发现信标（`NyanDesk-LAN-v1`） |
| `nyan-crypto` | `crates/nyan-crypto` | 基于 `ring` 的跨端一致密码原语：**ECDH-P256** 临时密钥交换、**ECDSA-P256** 主机身份签名与 **TOFU** 指纹校验、**PBKDF2-HMAC-SHA256**（10,000 轮）口令派生、**HKDF-SHA256** 会话/热升级密钥派生及 **AES-256-GCM** 全帧认证加密 |
| `nyan-codec` | `crates/nyan-codec` | **Tile-Delta** 脏矩形 2D 合并编解码器、4:4:4 静帧补偿支持、BGRA/NV12 与 BGRA/AYUV（含 DRS 缩放 `bgra_to_ayuv_scaled`）色彩转换、立体声 **IMA-ADPCM**，以及内置静态编译 **libopus 1.5.2**（`opus` feature，默认启用）动态码率音频编解码 |
| `nyan-transport` | `crates/nyan-transport` | 闭环自适应码率与动态分辨率缩放控制器（`abr`，含静止帧防误判拥塞）、4 级严格 QoS 调度队列（`qos`：`Critical > Audio > Video > Bulk`）、**GF(256) Cauchy RS-FEC** 与零队头阻塞 UDP 媒体数据报（`fec`）、延迟感知可靠 UDP（`reliable_udp`，512 分片媒体缓冲与 `PKT_MEDIA_ACK` 带宽估计、媒体/大文件背压隔离）、加密连接与 Make-Before-Break `"NYUP"` 中继到 P2P 热升级（`connection`）、双向 SHA-256 文件传输与落盘确认 ACK（`file_transfer`）、3 端口 STUN NAT 画像探测与 UPnP/NAT-PMP/PCP 主动端口映射（`nat_probe`）、多策略打洞引擎（`hole_punch`：`PortPredict`、`BirthdaySpray`、双对称 NAT 下保留 Global IPv6 双栈竞速）及 `"NYTP"` TCP 同时打开穿透（`tcp_punch`） |
| `nyan-android-ffi` | `crates/nyan-android-ffi` | 面向 Android Kotlin（`com.nyandesk.android.core.NativeCore`）的 C-ABI 与可选 JNI 桥接库（`cdylib` / `rlib`），提供协议版本、Tile-Delta 解码器句柄与 `NetworkFeedback` 序列化 JNI 入口及完整 C-ABI 密码/解码/QoS 接口 |

## 与生态仓库的协同方式

本仓库通常与 `Nyan-Desk` 检出于同一工作区父目录，以便 `Nyan-Desk` 通过相对路径直接引用各共享 crate：

```text
<workspace-root>/
├── Nyan-Desk-Core/      # 本仓库（跨端协议 / 加密 / 编解码 / 传输 / JNI 桥接）
├── Nyan-Desk/           # Windows 桌面端（Rust + GPUI Kit + Material Design 3）
├── Nyan-Desk-Service/   # 信令、STUN 与加密中继服务端（Rust + Axum + SQLite + M3 Web UI）
└── Nyan-Desk-android/   # Android 远程控制端（Kotlin + Jetpack Compose + M3，可选加载 libnyan_android_ffi.so）
```

## 编译与测试

### 环境要求

- Rust Stable（Edition 2021）
- C 编译器（编译默认 `opus` feature 内置的 `crates/nyan-codec/vendor/opus` 需要；Windows 使用 MSVC 2022，Linux/macOS 使用 GCC 或 Clang）

### 常用命令

```powershell
# 运行全量单元测试与多 NAT 穿透测试
cargo test --workspace

# 静态检查
cargo clippy --workspace --all-targets
```
