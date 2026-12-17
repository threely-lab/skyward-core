//! Network helpers that keep the core's own sockets out of the VPN tunnel.
//!
//! On Android every outbound socket must be passed to `VpnService.protect()`
//! before it connects, otherwise the kernel routes the connection back into
//! our own TUN interface and the core can never reach a proxy or a DIRECT
//! destination. `protect_fd` is a no-op on platforms without a VPN.

use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "android")]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpSocket, UdpSocket};

use crate::adapter::{BoxedStream, Outbound};
use crate::common::TargetAddr;

/// The chain of entry proxies a dial must pass through before reaching the
/// actual destination. Each hop connects to the next hop's server; the last
/// hop connects directly. Scoped per task so concurrent dials keep separate
/// chains and so spawned helper tasks inherit the right one.
#[derive(Clone)]
pub struct DialChain {
    pub hops: Vec<Arc<dyn Outbound>>,
    pub names: Arc<Vec<String>>,
}

#[derive(Clone)]
pub struct DnsRoute {
    outbound: Arc<dyn Outbound>,
    chain: DialChain,
}

impl DnsRoute {
    pub(crate) fn new(outbound: Arc<dyn Outbound>, chain: DialChain) -> Self {
        Self { outbound, chain }
    }

    pub(crate) async fn connect(&self, addr: SocketAddr) -> io::Result<BoxedStream> {
        let target = TargetAddr::Ip(addr.ip(), addr.port());
        DIAL_CHAIN
            .scope(self.chain.clone(), self.outbound.connect(&target))
            .await
    }
}

tokio::task_local! {
    pub static DIAL_CHAIN: DialChain;
}

/// Connect a TCP socket to `addr`, protecting it from the VPN first.
///
/// When a dial chain is in scope, the connection is opened through the entry
/// hops instead of directly: `head.connect(addr)` yields a byte pipe to
/// `addr` (the next hop's server), and recursion consumes the remaining hops.
/// The direct branch is unchanged for ordinary dials, so no global state is
/// touched and fetch/DIRECT traffic is never redirected.
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<BoxedStream> {
    let chain = DIAL_CHAIN.try_with(|c| c.clone()).ok();
    if let Some(chain) = chain {
        if let Some((head, tail)) = chain.hops.split_first() {
            let target = TargetAddr::Ip(addr.ip(), addr.port());
            let rest = DialChain {
                hops: tail.to_vec(),
                names: chain.names,
            };
            let dial = head.connect(&target);
            return DIAL_CHAIN.scope(rest, dial).await;
        }
    }
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(target_os = "android")]
    crate::jni::protect_fd(socket.as_raw_fd());
    #[cfg(windows)]
    crate::tun::windows::protect_socket(std::os::windows::io::AsRawSocket::as_raw_socket(&socket), addr.ip())?;
    let stream = socket
        .connect(addr)
        .await
        .map_err(|e| io::Error::new(e.kind(), e.to_string()))?;
    Ok(Box::new(stream))
}

/// Send one DNS query to `server` over a protected UDP socket and return the
/// IP answers. Using a protected socket (instead of the system resolver) is
/// what breaks the loop that otherwise sends the core's own lookups into the
/// VPN it is hosting.
/// A DNS answer with its response code, so the DNS page can show NXDOMAIN
/// and friends instead of only the addresses.
pub struct DnsAnswer {
    pub addrs: Vec<IpAddr>,
    pub rcode: String,
}

pub async fn resolve_socket_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    #[cfg(windows)]
    if crate::tun::windows::active() {
        return Ok(crate::dns::resolve_host(host).await?.into_iter()
            .map(|ip| SocketAddr::new(ip, port)).collect());
    }
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

fn rcode_name(code: u8) -> &'static str {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "RCODE",
    }
}

/// Flags are bytes 2-3; the low nibble is the response code, readable even
/// when the answer section is empty (NXDOMAIN) or malformed.
fn response_rcode(packet: &[u8]) -> String {
    if packet.len() >= 4 {
        rcode_name(packet[3] & 0x0f).to_string()
    } else {
        String::new()
    }
}

pub async fn dns_query(server: SocketAddr, name: &str, qtype: u16) -> io::Result<DnsAnswer> {
    let socket = if server.is_ipv4() {
        UdpSocket::bind(("0.0.0.0", 0)).await?
    } else {
        UdpSocket::bind(("[::]", 0)).await?
    };
    #[cfg(target_os = "android")]
    crate::jni::protect_fd(socket.as_raw_fd());
    #[cfg(windows)]
    crate::tun::windows::protect_socket(std::os::windows::io::AsRawSocket::as_raw_socket(&socket), server.ip())?;
    socket.connect(server).await?;

    let query = build_query(name, qtype);
    socket.send(&query).await?;

    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(4), socket.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns query timed out"))??;
    let packet = &buf[..n];
    decode_dns_answer(packet, &query)
}

pub(crate) fn decode_dns_answer(packet: &[u8], query: &[u8]) -> io::Result<DnsAnswer> {
    if packet.len() < 12 || query.len() < 12 || packet[..2] != query[..2]
        || packet[2] & 0xf8 != 0x80 || packet[2] & 0x02 != 0
        || packet[4..6] != [0, 1] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DNS response"));
    }
    let end = skip_name(packet, 12).and_then(|pos| pos.checked_add(4))
        .filter(|end| *end <= packet.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS question"))?;
    if packet[12..end] != query[12..] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS question mismatch"));
    }
    Ok(DnsAnswer { addrs: parse_response(packet).unwrap_or_default(), rcode: response_rcode(packet) })
}

pub(crate) fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut packet = Vec::new();
    let id: u16 = rand::random();
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in name.split('.').filter(|l| !l.is_empty()) {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN
    packet
}

/// Parse the first A/AAAA answer from a DNS response.
fn parse_response(packet: &[u8]) -> Option<Vec<IpAddr>> {
    const MAX_DNS_ANSWERS: usize = 32;

    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12;

    for _ in 0..qdcount {
        pos = skip_name(packet, pos)?;
        pos += 4;
    }

    let mut out = Vec::with_capacity(ancount.min(MAX_DNS_ANSWERS));
    for _ in 0..ancount {
        if out.len() >= MAX_DNS_ANSWERS {
            break;
        }
        pos = skip_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            return None;
        }
        match rtype {
            1 if rdlen == 4 => {
                out.push(IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[pos],
                    packet[pos + 1],
                    packet[pos + 2],
                    packet[pos + 3],
                )));
            }
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[pos..pos + 16]);
                out.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        pos += rdlen;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Skip a (possibly compressed) domain name, returning the offset after it.
fn skip_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *packet.get(pos)? as usize;
        if len & 0xc0 == 0xc0 {
            return Some(pos + 2);
        }
        if len == 0 {
            return Some(pos + 1);
        }
        pos += 1 + len;
        if pos >= packet.len() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use async_trait::async_trait;

    /// Records the target it was asked to connect to, and hands back a pipe
    /// that immediately EOFs. Enough to observe the dial chain's behaviour.
    struct SpyOutbound {
        hits: Arc<Mutex<Vec<String>>>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Outbound for SpyOutbound {
        fn name(&self) -> &str { "spy" }
        fn kind(&self) -> &str { "spy" }
        async fn connect(&self, target: &TargetAddr) -> io::Result<BoxedStream> {
            self.hits.lock().unwrap().push(target.address().to_string());
            self.calls.fetch_add(1, Ordering::SeqCst);
            let (reader, _writer) = tokio::io::duplex(8);
            Ok(Box::new(reader))
        }
    }

    #[tokio::test]
    async fn connect_tcp_follows_dial_chain_instead_of_dialing_direct() {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let hop: Arc<dyn Outbound> = Arc::new(SpyOutbound { hits: hits.clone(), calls: calls.clone() });
        let chain = DialChain { hops: vec![hop], names: Arc::new(vec!["entry".into()]) };

        let addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let _ = DIAL_CHAIN.scope(chain, connect_tcp(addr)).await;

        // With one entry hop in scope, connect_tcp must delegate to it (not
        // open a direct socket): the spy saw exactly one dial to the address.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(hits.lock().unwrap().as_slice(), &["93.184.216.34:443".to_string()]);
    }

    #[tokio::test]
    async fn connect_tcp_without_chain_uses_direct_path() {
        // No scope -> no spy involvement; a closed local port fails fast
        // through the direct TcpSocket branch (the spy must not be called).
        let hits = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let hop: Arc<dyn Outbound> = Arc::new(SpyOutbound { hits: hits.clone(), calls: calls.clone() });
        let chain = DialChain { hops: vec![hop], names: Arc::new(vec!["entry".into()]) };

        // Scope a DIFFERENT task-local context that is then dropped: because
        // scope ends before the dial, connect_tcp sees no chain here.
        let _ = async { DIAL_CHAIN.scope(chain, async {}).await; }.await;
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let _ = connect_tcp(addr).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn builds_well_formed_query() {
        let q = build_query("example.com", 1);
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1);
        assert_eq!(q[12], 7);
        assert_eq!(&q[13..20], b"example");
        assert_eq!(q[20], 3);
        assert_eq!(&q[21..24], b"com");
        assert_eq!(q[24], 0);
        assert_eq!(u16::from_be_bytes([q[25], q[26]]), 1);
    }

    #[test]
    fn parses_a_response() {
        // Hand-built response for example.com -> 1.2.3.4
        let mut p = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        p.extend_from_slice(&[7]);
        p.extend_from_slice(b"example");
        p.extend_from_slice(&[3]);
        p.extend_from_slice(b"com");
        p.push(0);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0xc00cu16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&60u32.to_be_bytes());
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&[1, 2, 3, 4]);
        let out = parse_response(&p).unwrap();
        assert!(out.contains(&"1.2.3.4".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn caps_dns_answer_addresses() {
        let mut packet = build_query("example.com", 1);
        packet[2..4].copy_from_slice(&[0x81, 0x80]);
        packet[6..8].copy_from_slice(&40u16.to_be_bytes());
        for value in 0..40u8 {
            packet.extend_from_slice(&[
                0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, value,
            ]);
        }
        assert_eq!(parse_response(&packet).unwrap().len(), 32);
    }

    #[test]
    fn skips_compressed_names() {
        let mut p = vec![0xc0, 0x0c];
        assert_eq!(skip_name(&p, 0), Some(2));
        let mut q = vec![3, b'a', b'b', b'c', 0];
        assert_eq!(skip_name(&q, 0), Some(5));
        q.push(7);
        assert_eq!(skip_name(&q, 0), Some(5));
    }

    #[test]
    fn response_rcode_reads_the_flags_nibble() {
        // NOERROR with an answer, NXDOMAIN with none, and a short packet.
        assert_eq!(response_rcode(&[0, 0, 0x81, 0x80]), "NOERROR");
        assert_eq!(response_rcode(&[0, 0, 0x81, 0x83]), "NXDOMAIN");
        assert_eq!(response_rcode(&[0, 0, 0x81, 0x82]), "SERVFAIL");
        assert_eq!(response_rcode(&[0, 0]), "");
    }

    #[test]
    fn nxdomain_packet_parses_to_no_addresses() {
        // Header only: QDCOUNT=1, ANCOUNT=0, RCODE=3, then the question.
        let mut p = vec![
            0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0,
        ];
        p.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        p.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(response_rcode(&p), "NXDOMAIN");
        assert!(parse_response(&p).is_none());
    }
}
