use super::tls::Transport;
use bls12_381::Scalar;
use futures_util::future::try_join_all;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::io::{self, Error, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};

const IO_TIMEOUT: Duration = Duration::from_secs(120);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);
const MAGIC: &[u8; 8] = b"MAUTH005";
const HELLO_LEN: usize = 24;

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

#[derive(Deserialize)]
struct Endpoint {
    id: usize,
    ip: IpAddr,
    port: u16,
}

#[derive(Deserialize)]
struct Config {
    servers: Vec<Endpoint>,
}

pub struct Params {
    pub id: usize, // 0 表示客户端
    pub t: usize,
    pub n: usize,
    pub iterations: u64,
    addresses: BTreeMap<usize, SocketAddr>,
    source_ip: Option<IpAddr>,
    tls: Option<Transport>,
}

impl Params {
    pub fn from_args(server: bool) -> io::Result<Self> {
        let usage = if server {
            "usage: server <id> 128 <t> <n>"
        } else {
            "usage: client 128 <t> <n> [iterations]"
        };
        let args: Vec<usize> = env::args()
            .skip(1)
            .map(|arg| arg.parse().map_err(|_| invalid(usage)))
            .collect::<io::Result<_>>()?;
        let (id, security, t, n, iterations) = match (server, args.as_slice()) {
            (true, &[id, security, t, n]) if id > 0 => (id, security, t, n, 0),
            (false, &[security, t, n]) => (0, security, t, n, 1),
            (false, &[security, t, n, count]) if count > 0 => (0, security, t, n, count),
            _ => return Err(invalid(usage)),
        };
        if security != 128 || t < 2 || t > n || id > n || n > u32::MAX as usize {
            return Err(invalid(
                "expected security=128, 2 <= t <= n and server ID in 1..=n",
            ));
        }
        let path =
            env::var_os("MULTIAUTH_CONFIG").unwrap_or_else(|| "src/config/ipfile.json".into());
        let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
        let mut addresses = BTreeMap::new();
        let mut seen = HashSet::new();
        for endpoint in config.servers {
            let addr = SocketAddr::new(endpoint.ip, endpoint.port);
            if endpoint.port == 0
                || endpoint.id == 0
                || endpoint.ip.is_unspecified()
                || !seen.insert(addr)
                || addresses.insert(endpoint.id, addr).is_some()
            {
                return Err(invalid("invalid or duplicate server ID/address"));
            }
        }
        addresses.retain(|&id, _| id <= n);
        if addresses.len() != n {
            return Err(invalid("missing server address in 1..=n"));
        }
        let source_ip = env::var_os("MULTIAUTH_SOURCE_IP")
            .map(|ip| {
                ip.to_string_lossy()
                    .parse()
                    .map_err(|_| invalid("invalid source IP"))
            })
            .transpose()?;
        Ok(Self {
            tls: env::var_os("MULTIAUTH_CERT_DIR")
                .map(|dir| Transport::load(dir.as_ref(), id, n))
                .transpose()?,
            source_ip,
            id,
            t,
            n,
            iterations: iterations as u64,
            addresses,
        })
    }

    // 双向握手同时检查对端编号、目标编号和实验参数。
    fn hello(&self, sender: usize, receiver: usize) -> [u8; HELLO_LEN] {
        let mut bytes = [0; HELLO_LEN];
        bytes[..8].copy_from_slice(MAGIC);
        for (chunk, value) in bytes[8..]
            .chunks_exact_mut(4)
            .zip([sender, receiver, self.t, self.n])
        {
            chunk.copy_from_slice(&(value as u32).to_be_bytes());
        }
        bytes
    }

    async fn connect(&self, peer: usize, addr: SocketAddr) -> io::Result<(usize, Link)> {
        let start = Instant::now();
        let socket = loop {
            let connection = if let Some(ip) = self.source_ip {
                let socket = if ip.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                socket.bind(SocketAddr::new(ip, 0))?;
                socket.connect(addr).await
            } else {
                TcpStream::connect(addr).await
            };
            match connection {
                Ok(socket) => break socket,
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    sleep(Duration::from_millis(3)).await
                }
                Err(e) => return Err(e),
            }
        };
        socket.set_nodelay(true)?;
        let tcp = start.elapsed();
        let (mut link, identity) = self.secure(socket, Some(peer)).await?;
        if identity.is_some_and(|id| id != peer) {
            return Err(invalid("wrong TLS server identity"));
        }
        link.tcp = tcp;
        let socket = &mut link.socket;
        socket.write_all(&self.hello(self.id, peer)).await?;
        let mut reply = [0; HELLO_LEN];
        timeout(IO_TIMEOUT, socket.read_exact(&mut reply)).await??;
        if reply != self.hello(peer, self.id) {
            return Err(invalid("server handshake mismatch"));
        }
        Ok((peer, link))
    }

    async fn secure(
        &self,
        socket: TcpStream,
        target: Option<usize>,
    ) -> io::Result<(Link, Option<usize>)> {
        let start = Instant::now();
        if let Some(tls) = &self.tls {
            let (stream, id) = timeout(IO_TIMEOUT, tls.handshake(socket, target)).await??;
            let mut link = Link::new(Box::new(stream));
            link.tls = start.elapsed();
            Ok((link, Some(id)))
        } else {
            Ok((Link::new(Box::new(socket)), None))
        }
    }

    async fn accept_one(
        &self,
        listener: &TcpListener,
        expected: usize,
    ) -> io::Result<(usize, Link)> {
        let (socket, _) = listener.accept().await?;
        socket.set_nodelay(true)?;
        let (mut link, identity) = self.secure(socket, None).await?;
        let mut hello = [0; HELLO_LEN];
        timeout(IO_TIMEOUT, link.socket.read_exact(&mut hello)).await??;
        let peer = u32::from_be_bytes(hello[8..12].try_into().unwrap()) as usize;
        if peer >= expected
            || identity.is_some_and(|id| id != peer)
            || hello != self.hello(peer, self.id)
        {
            return Err(invalid("invalid identity or inconsistent parameters"));
        }
        link.socket.write_all(&self.hello(self.id, peer)).await?;
        Ok((peer, link))
    }

    pub async fn connect_all(&self) -> io::Result<Links> {
        self.connect_mesh(self.n).await
    }

    // Every server accepts the client. Only servers 1..=mesh form peer links.
    pub async fn connect_mesh(&self, mesh: usize) -> io::Result<Links> {
        let end = if self.id == 0 { self.n } else { mesh };
        let outgoing = self
            .addresses
            .iter()
            .filter(|&(&id, _)| id > self.id && id <= end)
            .map(|(&id, &addr)| self.connect(id, addr));
        let incoming = async {
            if self.id == 0 {
                return Ok(Vec::new());
            }
            let listener = TcpListener::bind(self.addresses[&self.id]).await?;
            let expected = if self.id <= mesh { self.id } else { 1 };
            try_join_all((0..expected).map(|_| self.accept_one(&listener, expected))).await
        };
        let (mut accepted, connected) = timeout(STARTUP_TIMEOUT, async {
            tokio::try_join!(incoming, try_join_all(outgoing))
        })
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "TCP startup exceeded 180s"))??;
        accepted.extend(connected);
        let count = accepted.len();
        let links: Links = accepted.into_iter().collect();
        if links.len() != count {
            return Err(invalid("duplicate server ID"));
        }
        Ok(links)
    }
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

pub type Links = BTreeMap<usize, Link>;

pub struct Link {
    socket: Box<dyn Stream>,
    pub tcp: Duration,
    pub tls: Duration,
    sent: u64,
    received: u64,
}

impl Link {
    fn new(socket: Box<dyn Stream>) -> Self {
        Self {
            socket,
            tcp: Duration::ZERO,
            tls: Duration::ZERO,
            sent: 0,
            received: 0,
        }
    }

    // 固定长度消息，由协议轮次确定长度。超时或短读后结束本次实验。
    pub async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        timeout(IO_TIMEOUT, self.socket.write_all(bytes)).await??;
        self.sent += bytes.len() as u64;
        Ok(())
    }

    pub async fn receive(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        timeout(IO_TIMEOUT, self.socket.read_exact(bytes)).await??;
        self.received += bytes.len() as u64;
        Ok(())
    }

    pub async fn send_scalar(&mut self, value: Scalar) -> io::Result<()> {
        self.send(&value.to_bytes()).await
    }

    pub async fn receive_scalar(&mut self) -> io::Result<Scalar> {
        let mut bytes = [0; 32];
        self.receive(&mut bytes).await?;
        decode_scalar(&bytes)
    }

    pub(super) async fn exchange(&mut self, bytes: &[u8], reply: &mut [u8]) -> io::Result<()> {
        let (mut reader, mut writer) = tokio::io::split(&mut self.socket);
        timeout(IO_TIMEOUT, async {
            tokio::try_join!(writer.write_all(bytes), reader.read_exact(reply))
        })
        .await??;
        self.sent += bytes.len() as u64;
        self.received += reply.len() as u64;
        Ok(())
    }

    pub fn traffic(&self) -> (u64, u64) {
        (self.sent, self.received)
    }
}

pub fn decode_scalar(bytes: &[u8; 32]) -> io::Result<Scalar> {
    Option::from(Scalar::from_bytes(bytes)).ok_or_else(|| invalid("invalid scalar encoding"))
}

pub async fn broadcast(links: &mut Links, bytes: &[u8]) -> io::Result<()> {
    try_join_all(links.values_mut().map(|link| link.send(bytes))).await?;
    Ok(())
}

/// 同时收发，避免所有参与者先写后读导致 TCP 缓冲区互相等待。
pub async fn broadcast_collect<const N: usize>(
    links: &mut Links,
    bytes: &[u8; N],
) -> io::Result<Vec<(usize, [u8; N])>> {
    try_join_all(links.iter_mut().map(|(&id, link)| async move {
        let mut reply = [0; N];
        link.exchange(bytes, &mut reply).await?;
        Ok((id, reply))
    }))
    .await
}

pub fn report(label: &str, links: &Links) {
    let sent: u64 = links.values().map(|link| link.sent).sum();
    let received: u64 = links.values().map(|link| link.received).sum();
    println!(
        "{label}: links={}, sent={sent} B, received={received} B, handshake={} B each direction",
        links.len(),
        links.len() * HELLO_LEN
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{
        auth_open::AuthOpen,
        messages::{AuthShare, OpenTriple},
    };

    // Two real TCP peers, independent IO and no testing hooks in the binaries.
    async fn links() -> (Links, Links) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let left = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (right, _) = listener.accept().await.unwrap();
        (
            Links::from([(2, Link::new(Box::new(left)))]),
            Links::from([(1, Link::new(Box::new(right)))]),
        )
    }

    fn params(id: usize) -> Params {
        Params {
            id,
            t: 2,
            n: 2,
            iterations: 1,
            addresses: BTreeMap::new(),
            source_ip: None,
            tls: None,
        }
    }

    #[tokio::test]
    async fn mismatched_session_aborts_before_input() {
        let (mut a, mut b) = links().await;
        let mut left = AuthOpen::new(&params(1), &mut a, &[1, 2], Scalar::one()).unwrap();
        let mut right = AuthOpen::new(&params(2), &mut b, &[1, 2], Scalar::one()).unwrap();
        let (l, r) = tokio::join!(left.begin_session(b"one"), right.begin_session(b"two"));
        assert!(l.is_err() && r.is_err());
    }

    #[tokio::test]
    async fn one_bad_mac_rejects_the_entire_vector() {
        let (mut a, mut b) = links().await;
        let mut left = AuthOpen::new(&params(1), &mut a, &[1, 2], Scalar::one()).unwrap();
        let mut right = AuthOpen::new(&params(2), &mut b, &[1, 2], Scalar::one()).unwrap();
        let (l, r) = tokio::join!(left.begin_session(b"test"), right.begin_session(b"test"));
        l.unwrap();
        r.unwrap();
        let valid = vec![AuthShare::public(Scalar::one(), Scalar::one()); 256];
        let mut modified = valid.clone();
        modified[255].mac += Scalar::one();
        let checks = vec![
            OpenTriple {
                a: Scalar::zero(),
                b: Scalar::one(),
                c: Scalar::zero()
            };
            256
        ];
        let (l, r) = tokio::join!(
            left.open_slice(&valid, &checks),
            right.open_slice(&modified, &checks)
        );
        for outcome in [l, r] {
            assert!(
                outcome
                    .unwrap_err()
                    .to_string()
                    .contains("MAC check failed")
            );
        }
    }
}
