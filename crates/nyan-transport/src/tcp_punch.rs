//! TCP Simultaneous Open (`SO_REUSEADDR` / `SO_REUSEPORT`) P2P hole-punching for networks
//! where UDP is blocked, severely rate-limited, or drops non-TCP flows.
//!
//! Verification handshake:
//! Every accepted or connected TCP peer exchanges a fixed 36-byte token frame:
//! `[4B "NYTP"][32B session_token prefix padded with 0x00]`
//! so stray LAN scanners or mismatched peers are rejected immediately before returning `TcpStream`.

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;

pub const TCP_PUNCH_MAGIC: [u8; 4] = *b"NYTP";
pub const TCP_PUNCH_HANDSHAKE_LEN: usize = 36;

/// Builds the 36-byte `"NYTP"` + 32-byte session token verification frame.
pub fn build_tcp_punch_token(session_token: &str) -> [u8; TCP_PUNCH_HANDSHAKE_LEN] {
    let mut frame = [0u8; TCP_PUNCH_HANDSHAKE_LEN];
    frame[0..4].copy_from_slice(&TCP_PUNCH_MAGIC);
    let bytes = session_token.as_bytes();
    let copy_len = bytes.len().min(32);
    frame[4..4 + copy_len].copy_from_slice(&bytes[..copy_len]);
    frame
}

fn configure_reusable_tcp_socket(domain: Domain) -> io::Result<Socket> {
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    {
        let _ = sock.set_reuse_port(true);
    }
    let _ = sock.set_tcp_nodelay(true);
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Binds a TCP listener with `SO_REUSEADDR` (and `SO_REUSEPORT` on Unix) so outbound TCP
/// simultaneous-open sockets can share the exact same local port.
pub fn bind_reusable_tcp_listener(bind_addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = configure_reusable_tcp_socket(domain)?;
    if bind_addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    sock.bind(&SockAddr::from(bind_addr))?;
    sock.listen(16)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

/// Opens a reusable outbound TCP connection bound to `local_bind_addr` (falling back to an
/// ephemeral local port if the OS rejects the shared bind for a candidate).
async fn connect_reusable_tcp(
    local_bind_addr: SocketAddr,
    target: SocketAddr,
    attempt_timeout: Duration,
) -> io::Result<TcpStream> {
    let domain = if target.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };

    // Prefer binding to `local_bind_addr` when address families match so NAT reuses the exact
    // same external TCP mapping as our listener / STUN observation.
    let reusable_socket = if local_bind_addr.is_ipv6() == target.is_ipv6() {
        let sock = configure_reusable_tcp_socket(domain)?;
        if sock.bind(&SockAddr::from(local_bind_addr)).is_ok() {
            Some(tokio::net::TcpSocket::from_std_stream(sock.into()))
        } else {
            None
        }
    } else {
        None
    };

    let stream = if let Some(ts) = reusable_socket {
        match tokio::time::timeout(attempt_timeout, ts.connect(target)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                // Fallback to standard ephemeral connect (covers LAN / UPnP peer listeners when
                // Windows rejects shared-port connect against the same 4-tuple).
                let _ = e;
                tokio::time::timeout(attempt_timeout, TcpStream::connect(target))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp punch timed out"))??
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tcp punch connect timed out",
                ))
            }
        }
    } else {
        tokio::time::timeout(attempt_timeout, TcpStream::connect(target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp punch timed out"))??
    };

    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Verifies the 36-byte `"NYTP"` session token handshake on both directions simultaneously.
async fn verify_tcp_punch_stream(
    mut stream: TcpStream,
    expected_token: [u8; TCP_PUNCH_HANDSHAKE_LEN],
) -> io::Result<TcpStream> {
    let _ = stream.set_nodelay(true);
    let mut remote_token = [0u8; TCP_PUNCH_HANDSHAKE_LEN];

    tokio::time::timeout(Duration::from_millis(1200), async {
        stream.write_all(&expected_token).await?;
        stream.flush().await?;
        stream.read_exact(&mut remote_token).await?;
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "NYTP handshake timeout"))??;

    if remote_token != expected_token {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "NYTP session token mismatch",
        ));
    }

    Ok(stream)
}

/// Executes concurrent TCP Simultaneous Open (`SO_REUSEADDR`/`SO_REUSEPORT` listener + staggered
/// outbound connects from the same local port) against `peer_candidates` and verifies the `"NYTP"`
/// session token before returning the first verified `TcpStream`.
pub async fn tcp_simultaneous_punch(
    local_bind_addr: SocketAddr,
    session_token: &str,
    peer_candidates: Vec<SocketAddr>,
    punch_delay_ms: u32,
    timeout: Duration,
) -> io::Result<TcpStream> {
    if peer_candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no TCP punch candidates provided",
        ));
    }

    let listener = bind_reusable_tcp_listener(local_bind_addr)?;
    let bound_addr = listener.local_addr()?;
    let expected_token = build_tcp_punch_token(session_token);
    let cancel = Arc::new(Notify::new());
    let deadline = tokio::time::Instant::now() + timeout;

    let mut join_set: JoinSet<Option<TcpStream>> = JoinSet::new();

    // Task 1: Inbound acceptor on the reusable local TCP port.
    {
        let cancel_c = Arc::clone(&cancel);
        join_set.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_c.notified() => return None,
                    accepted = listener.accept() => {
                        if let Ok((stream, _peer)) = accepted {
                            if let Ok(verified) = verify_tcp_punch_stream(stream, expected_token).await {
                                return Some(verified);
                            }
                        }
                    }
                }
            }
        });
    }

    // Tasks 2..N: Outbound reusable-port SYN attempts to each candidate endpoint.
    let delay = Duration::from_millis(punch_delay_ms.min(500) as u64);
    for (idx, target) in peer_candidates.into_iter().take(12).enumerate() {
        let cancel_c = Arc::clone(&cancel);
        join_set.spawn(async move {
            if !delay.is_zero() {
                tokio::select! {
                    _ = cancel_c.notified() => return None,
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            // Small per-candidate stagger so simultaneous SYN packets don't collide locally.
            if idx > 0 {
                tokio::select! {
                    _ = cancel_c.notified() => return None,
                    _ = tokio::time::sleep(Duration::from_millis((idx as u64) * 35)) => {}
                }
            }

            for _round in 0..8 {
                tokio::select! {
                    _ = cancel_c.notified() => return None,
                    res = connect_reusable_tcp(bound_addr, target, Duration::from_millis(900)) => {
                        if let Ok(stream) = res {
                            if let Ok(verified) = verify_tcp_punch_stream(stream, expected_token).await {
                                return Some(verified);
                            }
                        }
                    }
                }
                tokio::select! {
                    _ = cancel_c.notified() => return None,
                    _ = tokio::time::sleep(Duration::from_millis(220)) => {}
                }
            }
            None
        });
    }

    let winner = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                cancel.notify_waiters();
                join_set.abort_all();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP simultaneous open punch timed out",
                ));
            }
            joined = join_set.join_next() => {
                match joined {
                    Some(Ok(Some(stream))) => break stream,
                    Some(_) => {
                        if join_set.is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "all TCP punch attempts failed",
                            ));
                        }
                    }
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "TCP simultaneous open punch ended without match",
                        ));
                    }
                }
            }
        }
    };

    cancel.notify_waiters();
    join_set.abort_all();
    Ok(winner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn tcp_simultaneous_open_loopback_handshake_and_data() {
        // Reserve two free loopback ports then release immediately so both peers bind & punch.
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = l1.local_addr().unwrap();
        let addr_b = l2.local_addr().unwrap();
        drop(l1);
        drop(l2);

        let token = "tcp-sim-open-verify-token-2026".to_string();
        let (res_a, res_b) = tokio::join!(
            tcp_simultaneous_punch(addr_a, &token, vec![addr_b], 0, Duration::from_secs(4)),
            tcp_simultaneous_punch(addr_b, &token, vec![addr_a], 25, Duration::from_secs(4)),
        );

        let mut stream_a = res_a.expect("peer A TCP simultaneous punch must succeed");
        let mut stream_b = res_b.expect("peer B TCP simultaneous punch must succeed");

        stream_a.write_all(b"nyan-tcp-p2p").await.unwrap();
        let mut buf = [0u8; 12];
        stream_b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"nyan-tcp-p2p");
    }

    #[tokio::test]
    async fn tcp_punch_rejects_mismatched_session_token() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = l1.local_addr().unwrap();
        let addr_b = l2.local_addr().unwrap();
        drop(l1);
        drop(l2);

        let (res_a, res_b) = tokio::join!(
            tcp_simultaneous_punch(
                addr_a,
                "token-alpha",
                vec![addr_b],
                0,
                Duration::from_millis(600)
            ),
            tcp_simultaneous_punch(
                addr_b,
                "token-beta",
                vec![addr_a],
                0,
                Duration::from_millis(600)
            ),
        );
        assert!(res_a.is_err());
        assert!(res_b.is_err());
        let _ = IpAddr::V4(Ipv4Addr::LOCALHOST);
    }
}
