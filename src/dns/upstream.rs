use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::HttpBody;
use hyper::{Body, Request, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::adapter::tls::connect_tls_http1;
use crate::net::{build_query, decode_dns_answer, DnsAnswer};

#[derive(Debug, PartialEq, Eq)]
enum Upstream {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls {
        host: String,
        port: u16,
    },
    Https {
        host: String,
        port: u16,
        path: String,
    },
}

const MAX_BOOTSTRAP_ADDRESSES: usize = 16;

async fn dns_query_limited(
    gate: &Semaphore,
    addr: SocketAddr,
    name: &str,
    qtype: u16,
) -> io::Result<DnsAnswer> {
    let _permit = gate
        .acquire()
        .await
        .map_err(|_| invalid("DNS query gate is closed"))?;
    crate::net::dns_query(addr, name, qtype).await
}

async fn exchange_limited(
    gate: &Semaphore,
    upstream: &Upstream,
    addr: SocketAddr,
    packet: &[u8],
    route: Option<&crate::net::DnsRoute>,
) -> io::Result<DnsAnswer> {
    let _permit = gate
        .acquire()
        .await
        .map_err(|_| invalid("DNS query gate is closed"))?;
    exchange(upstream, addr, packet, route).await
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                decoded.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn split_fragment(server: &str) -> io::Result<(&str, Option<String>)> {
    let Some((endpoint, fragment)) = server.split_once('#') else {
        return Ok((server, None));
    };
    let mut proxy = None;
    for option in fragment.split('&') {
        if option.is_empty() || option.contains('=') {
            return Err(invalid("unsupported DNS upstream options"));
        }
        proxy = Some(percent_decode(option));
    }
    if proxy.as_deref().map_or(true, str::is_empty) {
        return Err(invalid("unsupported DNS upstream options"));
    }
    Ok((endpoint, proxy))
}

fn parse(server: &str) -> io::Result<Upstream> {
    let (server, _) = split_fragment(server)?;
    let address = |value: &str, port: u16| {
        value
            .parse::<SocketAddr>()
            .or_else(|_| value.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, port)))
            .map_err(|_| invalid("DNS UDP/TCP upstream must be an IP address"))
    };
    if let Some(value) = server.strip_prefix("udp://") {
        return address(value, 53).map(Upstream::Udp);
    }
    if let Some(value) = server.strip_prefix("tcp://") {
        return address(value, 53).map(Upstream::Tcp);
    }
    if !server.contains("://") {
        return address(server, 53).map(Upstream::Udp);
    }
    let uri: Uri = server
        .parse()
        .map_err(|_| invalid("invalid DNS upstream URL"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| invalid("missing DNS upstream host"))?;
    if authority.as_str().contains('@') {
        return Err(invalid("unsupported DNS upstream options"));
    }
    let host = uri
        .host()
        .ok_or_else(|| invalid("missing DNS upstream host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    match uri.scheme_str() {
        Some("tls") if uri.path().is_empty() || uri.path() == "/" => Ok(Upstream::Tls {
            host,
            port: uri.port_u16().unwrap_or(853),
        }),
        Some("https") => Ok(Upstream::Https {
            host,
            port: uri.port_u16().unwrap_or(443),
            path: uri
                .path_and_query()
                .map(|path| path.as_str())
                .filter(|s| !s.is_empty() && *s != "/")
                .unwrap_or("/dns-query")
                .to_string(),
        }),
        _ => Err(invalid(
            "unsupported DNS transport; refusing plaintext fallback",
        )),
    }
}

pub(super) fn proxy_name(server: &str) -> Option<String> {
    split_fragment(server).ok().and_then(|(_, proxy)| proxy)
}

fn routed_proxy_name(server: &str, allow_proxy_route: bool) -> Option<String> {
    allow_proxy_route.then(|| proxy_name(server)).flatten()
}

pub(super) async fn query(
    server: &str,
    name: &str,
    qtype: u16,
    bootstrap_servers: &[String],
    allow_proxy_route: bool,
) -> io::Result<DnsAnswer> {
    query_with_gate(
        server,
        name,
        qtype,
        bootstrap_servers,
        allow_proxy_route,
        Arc::new(Semaphore::new(4)),
    )
    .await
}

pub(super) async fn query_with_gate(
    server: &str,
    name: &str,
    qtype: u16,
    bootstrap_servers: &[String],
    allow_proxy_route: bool,
    query_gate: Arc<Semaphore>,
) -> io::Result<DnsAnswer> {
    let upstream = parse(server)?;
    let route = match routed_proxy_name(server, allow_proxy_route) {
        Some(name) => {
            let engine = crate::runtime_state::engine()
                .await
                .ok_or_else(|| invalid(format!("DNS proxy '{}' is unavailable", name)))?;
            Some(engine.outbounds.dns_route(&name).await?)
        }
        None => None,
    };
    if route.is_some() && matches!(&upstream, Upstream::Udp(_) | Upstream::Tcp(_)) {
        return Err(invalid("DNS proxy routing requires an encrypted DNS upstream"));
    }
    tokio::time::timeout(Duration::from_secs(8), async {
        let packet = build_query(name, qtype);
        match upstream {
            Upstream::Udp(addr) if route.is_none() => {
                dns_query_limited(&query_gate, addr, name, qtype).await
            }
            Upstream::Udp(addr) => {
                exchange_limited(&query_gate, &Upstream::Tcp(addr), addr, &packet, route.as_ref()).await
            }
            Upstream::Tcp(addr) => {
                exchange_limited(&query_gate, &Upstream::Tcp(addr), addr, &packet, route.as_ref()).await
            }
            Upstream::Tls { ref host, port } | Upstream::Https { ref host, port, .. } => {
                let addresses = if let Ok(ip) = host.parse::<IpAddr>() {
                    vec![ip]
                } else {
                    bootstrap_with_gate(host, bootstrap_servers, query_gate.clone()).await?
                };
                let mut last = invalid("DNS upstream has no address");
                for ip in addresses {
                    match exchange_limited(&query_gate, &upstream, SocketAddr::new(ip, port), &packet, route.as_ref()).await {
                        Ok(answer) => return Ok(answer),
                        Err(error) => last = error,
                    }
                }
                Err(last)
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS upstream timed out"))?
}

async fn bootstrap_with_gate(
    host: &str,
    servers: &[String],
    query_gate: Arc<Semaphore>,
) -> io::Result<Vec<IpAddr>> {
    let sources: Vec<(String, Option<SocketAddr>)> = if servers.is_empty() {
        vec![
            ("https://dns.alidns.com/dns-query".into(), Some("223.5.5.5:443".parse().unwrap())),
            ("https://cloudflare-dns.com/dns-query".into(), Some("1.1.1.1:443".parse().unwrap())),
        ]
    } else {
        servers.iter().map(|server| (server.clone(), None)).collect()
    };
    let mut pending = JoinSet::new();
    for (server, address) in sources {
        let host = host.to_string();
        let query_gate = query_gate.clone();
        let chain = crate::net::DIAL_CHAIN.try_with(Clone::clone).ok();
        pending.spawn(async move {
            let query = async {
                let upstream = parse(&server)?;
                let address = match address {
                    Some(address) => address,
                    None => match &upstream {
                        Upstream::Udp(address) | Upstream::Tcp(address) => *address,
                        Upstream::Tls { host, port } | Upstream::Https { host, port, .. } => {
                            SocketAddr::new(host.parse().map_err(|_| invalid("default-nameserver must use an IP address"))?, *port)
                        }
                    },
                };
                let ipv4_gate = query_gate.clone();
                let ipv6_gate = query_gate.clone();
                let ipv4 = async {
                    match &upstream {
                        Upstream::Udp(_) => dns_query_limited(&ipv4_gate, address, &host, 1).await,
                        _ => exchange_limited(&ipv4_gate, &upstream, address, &build_query(&host, 1), None).await,
                    }
                };
                let ipv6 = async {
                    match &upstream {
                        Upstream::Udp(_) => dns_query_limited(&ipv6_gate, address, &host, 28).await,
                        _ => exchange_limited(&ipv6_gate, &upstream, address, &build_query(&host, 28), None).await,
                    }
                };
                let (ipv4, ipv6) = tokio::join!(ipv4, ipv6);
                let mut addresses = Vec::new();
                let mut rcode = String::new();
                let mut failure = None;
                for answer in [ipv4, ipv6] {
                    match answer {
                        Ok(answer) => {
                            if rcode.is_empty() {
                                rcode = answer.rcode;
                            }
                            addresses.extend(answer.addrs);
                        }
                        Err(error) => failure = Some(error),
                    }
                }
                if !addresses.is_empty() {
                    Ok(DnsAnswer { addrs: addresses, rcode })
                } else {
                    Err(failure.unwrap_or_else(|| invalid("bootstrap returned no addresses")))
                }
            };
            let query = tokio::time::timeout(Duration::from_secs(2), query);
            let answer = match chain {
                Some(chain) => crate::net::DIAL_CHAIN.scope(chain, query).await,
                None => query.await,
            }
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "bootstrap timed out")));
            (server, answer)
        });
    }
    let mut failure = "no bootstrap DNS answers".to_string();
    let mut addresses = Vec::new();
    let mut deadline = None;
    loop {
        let answer = if let Some(deadline) = deadline {
            match tokio::time::timeout_at(deadline, pending.join_next()).await {
                Ok(answer) => answer,
                Err(_) => break,
            }
        } else {
            pending.join_next().await
        };
        let Some(Ok((server, answer))) = answer else {
            if pending.is_empty() { break; }
            continue;
        };
        match answer {
            Ok(answer) if !answer.addrs.is_empty() => {
                addresses.extend(answer.addrs);
                deadline.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(100));
            }
            Ok(answer) => failure = format!("{server}: {} returned no addresses", answer.rcode),
            Err(error) => failure = format!("{server}: {error}"),
        }
    }
    if addresses.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("bootstrap {host}: {failure}")));
    }
    addresses.sort_unstable();
    addresses.dedup();
    addresses.truncate(MAX_BOOTSTRAP_ADDRESSES);
    Ok(addresses)
}

async fn bootstrap(host: &str, servers: &[String]) -> io::Result<Vec<IpAddr>> {
    bootstrap_with_gate(host, servers, Arc::new(Semaphore::new(4))).await
}

async fn exchange(
    upstream: &Upstream,
    addr: SocketAddr,
    packet: &[u8],
    route: Option<&crate::net::DnsRoute>,
) -> io::Result<DnsAnswer> {
    let stream = match route {
        Some(route) => route.connect(addr).await?,
        None => crate::net::connect_tcp(addr).await?,
    };
    let mut stream = match upstream {
        Upstream::Tls { host, .. } | Upstream::Https { host, .. } => {
            connect_tls_http1(host, stream, true).await?
        }
        _ => stream,
    };
    let response = if let Upstream::Https { host, port, path } = upstream {
        let authority = if host.contains(':') {
            format!("[{}]:{}", host, port)
        } else {
            format!("{}:{}", host, port)
        };
        let (mut sender, connection) = hyper::client::conn::handshake(stream)
            .await
            .map_err(|error| io::Error::new(io::ErrorKind::Other, error))?;
        let driver = ConnectionTask(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let result = async {
            let request = Request::post(path)
                .header("Host", authority)
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .header("Connection", "close")
                .body(Body::from(packet.to_vec()))
                .map_err(|error| invalid(error.to_string()))?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|error| io::Error::new(io::ErrorKind::Other, error))?;
            if response.status() != 200
                || response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.split(';').next().unwrap_or("").trim())
                    != Some("application/dns-message")
            {
                return Err(invalid("invalid DoH response"));
            }
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|error| io::Error::new(io::ErrorKind::Other, error))?;
                if chunk.len() > 65535usize.saturating_sub(bytes.len()) {
                    return Err(invalid("DoH response too large"));
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok::<_, io::Error>(bytes)
        }
        .await;
        drop(driver);
        result?
    } else {
        stream.write_u16(packet.len() as u16).await?;
        stream.write_all(packet).await?;
        let len = stream.read_u16().await? as usize;
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes).await?;
        bytes
    };
    decode_dns_answer(&response, packet)
}

struct ConnectionTask(tokio::task::JoinHandle<()>);

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use std::sync::Arc;
    use tokio::net::{TcpListener, UdpSocket};

    fn response(packet: &[u8]) -> Vec<u8> {
        let mut answer = packet.to_vec();
        answer[2..4].copy_from_slice(&[0x81, 0x80]);
        answer[6..8].copy_from_slice(&[0, 1]);
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        answer
    }

    #[tokio::test]
    async fn explicit_udp_and_tcp_upstreams_return_validated_answers() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 512];
            let (size, peer) = udp.recv_from(&mut buffer).await.unwrap();
            udp.send_to(&response(&buffer[..size]), peer).await.unwrap();
        });
        let answer = query(&format!("udp://{addr}"), "example.com", 1, &[], true)
            .await
            .unwrap();
        assert_eq!(answer.addrs, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        server.await.unwrap();

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let size = stream.read_u16().await.unwrap() as usize;
            let mut packet = vec![0; size];
            stream.read_exact(&mut packet).await.unwrap();
            let answer = response(&packet);
            stream.write_u16(answer.len() as u16).await.unwrap();
            stream.write_all(&answer).await.unwrap();
        });
        let answer = query(&format!("tcp://{addr}"), "example.com", 1, &[], true)
            .await
            .unwrap();
        assert_eq!(answer.addrs, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn bootstrap_rejects_recursive_and_unsupported_servers_without_public_fallback() {
        for server in ["https://bootstrap.invalid/dns-query", "quic://192.0.2.1"] {
            let error = bootstrap("example.invalid", &[server.into()]).await.unwrap_err();
            assert!(error.to_string().contains(server), "{error}");
            assert!(error.to_string().contains("must use an IP address")
                || error.to_string().contains("unsupported DNS transport"), "{error}");
        }
    }

    #[tokio::test]
    async fn bootstrap_tcp_queries_keep_the_dial_chain() {
        let chain = crate::net::DialChain {
            hops: vec![Arc::new(crate::adapter::RejectOutbound::new("blocked"))],
            names: Arc::new(vec!["blocked".into()]),
        };
        let error = crate::net::DIAL_CHAIN.scope(
            chain,
            bootstrap("example.invalid", &["tcp://127.0.0.1:1".into()]),
        ).await.unwrap_err();
        assert!(error.to_string().contains("rejected by rule"), "{error}");
    }

    #[test]
    fn rejects_mismatched_and_truncated_dns_packets() {
        let packet = build_query("example.com", 1);
        let answer = response(&packet);
        assert!(decode_dns_answer(&answer, &packet).is_ok());
        for (offset, value) in [(0, answer[0] ^ 1), (2, 0x01), (2, 0x83), (5, 2), (13, b'z')] {
            let mut invalid = answer.clone();
            invalid[offset] = value;
            assert!(
                decode_dns_answer(&invalid, &packet).is_err(),
                "offset {offset}"
            );
        }
        assert!(decode_dns_answer(&answer[..14], &packet).is_err());
    }

    #[tokio::test]
    async fn encrypted_dns_and_downloads_reject_untrusted_certificates() {
        let cert = base64::engine::general_purpose::STANDARD.decode("MIIBWTCCAQugAwIBAgIUesYWyx4+i1F3m3tx3QspPCZ0LJkwBQYDK2VwMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEyMDcxNTE4MzNaFw0zNjEyMDQxNTE4MzNaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAqMAUGAytlcAMhAIw5mRp7ZthJwkiW3DIW6AkAAMMDYncf53WZfLp3Y9f6o28wbTAdBgNVHQ4EFgQU233CZXcfClGbP/v+DkA/duRhbQcwHwYDVR0jBBgwFoAU233CZXcfClGbP/v+DkA/duRhbQcwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARhwR/AAABgglsb2NhbGhvc3QwBQYDK2VwA0EAKPQZh3TjeGOU1YHU4mJugiAcSzxdVwPwz8AA6cMMGWeUMxgDv5B3w2r1h5Y+K5ozh4jn5UiMMrI737qYc74xAg==").unwrap();
        // Self-signed localhost fixture; this private key is used only by the test server.
        let key = base64::engine::general_purpose::STANDARD
            .decode("MC4CAQAwBQYDK2VwBCIEILeBWUr5Nx8bTT8a2p/mOUBI/+PUeKLsUziEXo+b1XUP")
            .unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert)],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
            )
            .unwrap();
        for scheme in ["tls", "https", "download"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config.clone()));
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                assert!(acceptor.accept(stream).await.is_err());
            });
            let error = if scheme == "download" {
                crate::fetch::fetch_url(&format!("https://{addr}/")).await.err().unwrap()
            } else {
                query(
                    &format!("{scheme}://{addr}/"),
                    "example.com",
                    1,
                    &[],
                    true,
                )
                .await
                .err()
                .unwrap()
            };
            assert!(
                error.to_string().contains("certificate"),
                "{scheme}: {error}"
            );
            tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn parses_encrypted_transports_and_rejects_unsupported_urls() {
        assert_eq!(
            parse("tls://dns.example:8853").unwrap(),
            Upstream::Tls {
                host: "dns.example".into(),
                port: 8853
            }
        );
        assert_eq!(
            parse("https://dns.example/dns-query?x=1").unwrap(),
            Upstream::Https {
                host: "dns.example".into(),
                port: 443,
                path: "/dns-query?x=1".into(),
            }
        );
        assert_eq!(
            proxy_name("https://8.8.8.8/dns-query#%E9%BB%98%E8%AE%A4%E4%BB%A3%E7%90%86"),
            Some("默认代理".into())
        );
        assert_eq!(
            routed_proxy_name("https://8.8.8.8/dns-query#Proxy", true),
            Some("Proxy".into())
        );
        assert_eq!(
            routed_proxy_name("https://8.8.8.8/dns-query#Proxy", false),
            None
        );
        assert_eq!(
            parse("https://8.8.8.8/dns-query#默认代理").unwrap(),
            Upstream::Https {
                host: "8.8.8.8".into(),
                port: 443,
                path: "/dns-query".into(),
            }
        );
        for value in [
            "http://1.1.1.1/dns-query",
            "quic://1.1.1.1",
            "https://user@dns.example/path",
            "https://dns.example/dns-query#",
            "https://dns.example/dns-query#Proxy&h3=true",
        ] {
            assert!(parse(value).is_err(), "{value}");
        }
    }

    #[tokio::test]
    async fn unsupported_transport_fails_without_a_network_fallback() {
        assert_eq!(
            query("quic://1.1.1.1", "example.com", 1, &[], true)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
