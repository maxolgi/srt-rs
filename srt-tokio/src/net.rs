use std::{
    collections::VecDeque,
    convert::TryFrom,
    error,
    fmt::{Debug, Display, Formatter},
    io::{self, Cursor, ErrorKind},
    net::SocketAddr,
    sync::Arc,
};

use bytes::BytesMut;
use futures::channel::mpsc::Receiver;
use futures::{channel::mpsc, prelude::*};
use socket2::{Domain, Protocol, Socket, Type};
use srt_protocol::packet::{Packet, ReceivePacketResult};
use tokio::net::{lookup_host, UdpSocket};

use crate::options::*;

pub async fn bind_socket(options: &SocketOptions) -> Result<UdpSocket, io::Error> {
    let socket = Socket::new(
        if options.connect.local.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;

    let send_buffer_size = usize::try_from(options.connect.udp_send_buffer_size.0).unwrap();
    let recv_buffer_size = usize::try_from(options.connect.udp_recv_buffer_size.0).unwrap();

    socket.set_nonblocking(true)?; // required for passing to tokio
    socket.set_recv_buffer_size(recv_buffer_size)?;
    socket.set_send_buffer_size(send_buffer_size)?;
    socket.bind(&options.connect.local.into())?;

    UdpSocket::from_std(socket.into())
}

pub async fn lookup_remote_host(remote: &SocketAddress) -> Result<SocketAddr, io::Error> {
    use SocketHost::*;
    let mut remote_address = match &remote.host {
        Domain(domain) => lookup_host(format!("{domain}:0"))
            .await?
            .next()
            .ok_or_else(|| {
                io::Error::new(ErrorKind::NotFound, OptionsError::InvalidRemoteAddress)
            })?,
        Ipv4(ipv4) => SocketAddr::new((*ipv4).into(), 0),
        Ipv6(ipv6) => SocketAddr::new((*ipv6).into(), 0),
    };
    if remote_address.port() == 0 {
        remote_address.set_port(remote.port);
    }
    Ok(remote_address)
}

pub struct PacketSocket {
    socket: Arc<UdpSocket>,
    stream: Option<mpsc::Receiver<ReceivePacketResult>>,
    buffer: BytesMut,
    // Batched-receive state: packets drained from the socket but not yet
    // handed to the caller. Without this, every `receive()` costs an
    // epoll wakeup + recvfrom syscall + parse — measured to cap a
    // multi-publisher listener at ~33k pkt/s aggregate (the run_loop is a
    // single task). Draining up to RECV_BATCH_MAX packets per wakeup and
    // serving them from this queue amortizes the per-packet syscall cost.
    pending: VecDeque<ReceivePacketResult>,
    // Cached so `parse` doesn't issue a getsockname syscall per packet.
    local_addr_cache: Option<SocketAddr>,
}

// Upper bound on packets drained from the socket in a single wakeup. Large
// enough to amortize wakeups at live-streaming rates (~20k pkt/s), small
// enough to yield back to the runtime promptly.
const RECV_BATCH_MAX: usize = 64;

impl PacketSocket {
    pub fn from_socket(socket: Arc<UdpSocket>, buffer_capacity: usize) -> Self {
        Self {
            socket,
            stream: None,
            buffer: BytesMut::with_capacity(buffer_capacity),
            pending: VecDeque::new(),
            local_addr_cache: None,
        }
    }

    pub fn clone_channel(
        &self,
        channel_buffer: usize,
    ) -> (mpsc::Sender<ReceivePacketResult>, Self) {
        let (packet_sender, packet_receiver) = mpsc::channel(channel_buffer);
        (
            packet_sender,
            Self {
                socket: self.socket.clone(),
                stream: Some(packet_receiver),
                buffer: BytesMut::with_capacity(self.buffer.capacity()),
                pending: VecDeque::new(),
                local_addr_cache: self.local_addr_cache,
            },
        )
    }

    pub async fn send(&mut self, packet: (Packet, SocketAddr)) -> Result<usize, io::Error> {
        self.buffer.clear();
        packet.0.serialize(&mut self.buffer);
        self.socket.send_to(&self.buffer, packet.1).await
    }

    pub async fn receive(&mut self) -> ReceivePacketResult {
        match self.stream.as_mut() {
            Some(stream) => Self::stream_receive(stream).await,
            None => self.socket_receive().await,
        }
    }

    async fn stream_receive(stream: &mut Receiver<ReceivePacketResult>) -> ReceivePacketResult {
        stream.next().await.unwrap_or_else(|| {
            Err(io::Error::new(ErrorKind::NotConnected, PacketStreamClosedError).into())
        })
    }

    async fn socket_receive(&mut self) -> ReceivePacketResult {
        loop {
            if let Some(packet) = self.pending.pop_front() {
                return packet;
            }
            self.socket.readable().await?;
            self.drain_socket_batch();
        }
    }

    // Drain up to RECV_BATCH_MAX packets from the socket into `pending`.
    // WouldBlock terminates the batch; other receive errors are queued so
    // the caller observes them in packet order.
    fn drain_socket_batch(&mut self) {
        for _ in 0..RECV_BATCH_MAX {
            self.buffer.clear();
            match self.socket.try_recv_buf_from(&mut self.buffer) {
                Ok((size, from)) => match self.parse(size, from) {
                    Ok(packet) => self.pending.push_back(Ok(packet)),
                    Err(e) => {
                        self.pending.push_back(Err(e));
                        break;
                    }
                },
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    self.pending.push_back(Err(e.into()));
                    break;
                }
            }
        }
    }

    fn parse(&mut self, size: usize, from: SocketAddr) -> ReceivePacketResult {
        let is_ipv6 = match self.local_addr_cache {
            Some(addr) => addr.is_ipv6(),
            None => {
                let addr = self.socket.local_addr()?;
                self.local_addr_cache = Some(addr);
                addr.is_ipv6()
            }
        };
        let packet = Packet::parse(&mut Cursor::new(&self.buffer[0..size]), is_ipv6)?;
        Ok((packet, from))
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct PacketStreamClosedError;

impl Display for PacketStreamClosedError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "packet stream was closed")
    }
}

impl error::Error for PacketStreamClosedError {}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;

    #[tokio::test]
    async fn resolve_dns() {
        let socket_address = SocketAddress {
            host: SocketHost::Domain("localhost".to_string()),
            port: 3000,
        };
        let remote_host = lookup_remote_host(&socket_address).await.unwrap();
        assert_matches!(
            remote_host.to_string().as_str(),
            "127.0.0.1:3000" | "[::1]:3000"
        );
    }
}
