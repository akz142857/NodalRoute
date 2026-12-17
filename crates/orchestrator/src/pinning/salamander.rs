//! Hysteria's Salamander envelope for certificate-only QUIC handshakes.
//! Payload data stays in sing-box. No local relay or detached forwarding task.
use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

pub(super) struct Socket {
    pub inner: Arc<dyn AsyncUdpSocket>,
    pub key: Vec<u8>,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Salamander")
    }
}

fn transform(key: &[u8], salt: &[u8], data: &mut [u8]) {
    let digest = Blake2b::<U32>::new()
        .chain_update(key)
        .chain_update(salt)
        .finalize();
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= digest[i % 32];
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        let salt: [u8; 8] = rand::random();
        let mut buf = Vec::with_capacity(tx.contents.len() + 8);
        buf.extend_from_slice(&salt);
        buf.extend_from_slice(tx.contents);
        transform(&self.key, &salt, &mut buf[8..]);
        self.inner.try_send(&Transmit {
            contents: &buf,
            segment_size: None,
            ..tx.clone()
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for (buf, m) in bufs.iter_mut().zip(&mut meta[..n]) {
            // This socket advertises one datagram per buffer.
            if m.len <= 8 || m.stride < m.len {
                m.len = 0;
                m.stride = 1;
                continue;
            }
            let payload = &mut buf[..m.len];
            let (salt, body) = payload.split_at_mut(8);
            transform(&self.key, salt, body);
            payload.copy_within(8.., 0);
            m.len -= 8;
            m.stride = m.len;
        }
        Poll::Ready(Ok(n))
    }
}
