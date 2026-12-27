//! UDP sockets for the DNS client.
//!
//! hickory's stock provider binds an unconnected socket to a port it picks
//! itself. Windows Firewall treats that as an app listening for inbound
//! traffic and asks the user to allow it. Each socket here talks to one
//! server only, so it gets an OS-chosen port and is connected to that
//! server: plain outbound traffic, and the kernel drops datagrams from
//! any other address.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use hickory_client::proto::runtime::{RuntimeProvider, TokioRuntimeProvider, TokioTime};
use hickory_client::proto::udp::DnsUdpSocket;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

pub struct ConnectedUdp {
    socket: UdpSocket,
    peer: SocketAddr,
}

impl ConnectedUdp {
    pub async fn connect(local: SocketAddr, peer: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(local).await?;
        socket.connect(peer).await?;
        Ok(Self { socket, peer })
    }
}

impl DnsUdpSocket for ConnectedUdp {
    type Time = TokioTime;

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut buf = ReadBuf::new(buf);
        ready!(self.socket.poll_recv(cx, &mut buf))?;
        Poll::Ready(Ok((buf.filled().len(), self.peer)))
    }

    // the socket is connected, and sendto with an address on a connected
    // socket fails on some systems (EISCONN on macOS), so use send.
    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        _target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.socket.poll_send(cx, buf)
    }
}

#[derive(Clone, Default)]
pub struct Provider(TokioRuntimeProvider);

impl RuntimeProvider for Provider {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = <TokioRuntimeProvider as RuntimeProvider>::Timer;
    type Udp = ConnectedUdp;
    type Tcp = <TokioRuntimeProvider as RuntimeProvider>::Tcp;

    fn create_handle(&self) -> Self::Handle {
        self.0.create_handle()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        self.0.connect_tcp(server_addr, bind_addr, timeout)
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        Box::pin(ConnectedUdp::connect(local_addr, server_addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;

    #[tokio::test]
    async fn socket_only_hears_its_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();

        let client = Provider::default()
            .bind_udp("127.0.0.1:0".parse().unwrap(), server_addr)
            .await
            .unwrap();
        let client_addr = client.socket.local_addr().unwrap();
        assert_ne!(client_addr.port(), 0);

        client.send_to(b"query", server_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], from), (&b"query"[..], client_addr));

        // the stranger's datagram is sent first and must never be delivered.
        stranger.send_to(b"spoof", client_addr).await.unwrap();
        server.send_to(b"reply", client_addr).await.unwrap();
        let (n, from) = poll_fn(|cx| client.poll_recv_from(cx, &mut buf)).await.unwrap();
        assert_eq!((&buf[..n], from), (&b"reply"[..], server_addr));
    }
}
