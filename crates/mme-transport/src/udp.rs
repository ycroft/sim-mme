//! Cross-platform S1-U (GTPv1-U) high-throughput UDP socket setup.

use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tracing::warn;

use crate::error::TransportError;

/// Standard 3GPP S1-U GTPv1-U UDP port (TS 29.281).
pub const GTPU_PORT: u16 = 2152;

/// Recommended default socket receive/send buffer size (16 MiB) for S1-U data plane.
pub const DEFAULT_GTPU_SOCKET_BUF_SIZE: usize = 16 * 1024 * 1024;

/// Binds a cross-platform `tokio::net::UdpSocket` configured for S1-U GTPv1-U traffic.
///
/// Configures:
/// - `SO_REUSEADDR` on all platforms.
/// - `SO_REUSEPORT` on Linux (`#[cfg(target_os = "linux")]`) for multi-worker RSS scaling.
/// - Large `SO_RCVBUF` and `SO_SNDBUF` (falling back gracefully with a warning if the OS
///   limits buffer sizing in unprivileged environments).
/// - Non-blocking mode prior to converting into `tokio::net::UdpSocket`.
pub fn bind_gtpu_udp_socket(
    addr: SocketAddr,
    buf_size: usize,
) -> Result<UdpSocket, TransportError> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    socket.set_reuse_address(true)?;

    #[cfg(target_os = "linux")]
    {
        socket.set_reuse_port(true)?;
    }

    if buf_size > 0 {
        if let Err(err) = socket.set_recv_buffer_size(buf_size) {
            warn!(
                requested_bytes = buf_size,
                error = %err,
                "failed to set SO_RCVBUF on GTP-U UDP socket; continuing with OS default"
            );
        }
        if let Err(err) = socket.set_send_buffer_size(buf_size) {
            warn!(
                requested_bytes = buf_size,
                error = %err,
                "failed to set SO_SNDBUF on GTP-U UDP socket; continuing with OS default"
            );
        }
    }

    socket.set_nonblocking(true)?;
    let sock_addr = SockAddr::from(addr);
    socket.bind(&sock_addr)?;

    let std_socket: std::net::UdpSocket = socket.into();
    let tokio_socket = UdpSocket::from_std(std_socket)?;
    Ok(tokio_socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bind_gtpu_udp_socket_loopback_send_recv() {
        let addr_a: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
        let addr_b: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");

        let sock_a = bind_gtpu_udp_socket(addr_a, 1024 * 1024).expect("bind sock_a");
        let sock_b = bind_gtpu_udp_socket(addr_b, 1024 * 1024).expect("bind sock_b");

        let local_b = sock_b.local_addr().expect("local_addr b");
        let payload = b"gtpu-test-payload";
        let sent = sock_a.send_to(payload, local_b).await.expect("send_to");
        assert_eq!(sent, payload.len());

        let mut buf = [0u8; 64];
        let (n, from) = sock_b.recv_from(&mut buf).await.expect("recv_from");
        assert_eq!(n, payload.len());
        assert_eq!(&buf[..n], payload);
        assert_eq!(from, sock_a.local_addr().expect("local_addr a"));
    }
}
