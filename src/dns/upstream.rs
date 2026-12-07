use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hyper::body::HttpBody;
use hyper::{Body, Request, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::adapter::tls::connect_tls_http1;
use crate::net::{build_query, decode_dns_answer, DnsAnswer};

#[derive(Debug, PartialEq, Eq)]
enum Upstream {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls { host: String, port: u16 },
    Https { host: String, port: u16, path: String },
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn parse(server: &str) -> io::Result<Upstream> {
    let address = |value: &str, port: u16| {
        value.parse::<SocketAddr>().or_else(|_| value.parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, port)))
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
    let uri: Uri = server.parse().map_err(|_| invalid("invalid DNS upstream URL"))?;
    let authority = uri.authority().ok_or_else(|| invalid("missing DNS upstream host"))?;
    if authority.as_str().contains('@') || server.contains('#') {
        return Err(invalid("unsupported DNS upstream options"));
    }
    let host = uri.host().ok_or_else(|| invalid("missing DNS upstream host"))?
        .trim_start_matches('[').trim_end_matches(']').to_string();
    match uri.scheme_str() {
        Some("tls") if uri.path().is_empty() || uri.path() == "/" => {
            Ok(Upstream::Tls { host, port: uri.port_u16().unwrap_or(853) })
        }
        Some("https") => Ok(Upstream::Https {
            host,
            port: uri.port_u16().unwrap_or(443),
            path: uri.path_and_query().map(|path| path.as_str()).filter(|s| !s.is_empty() && *s != "/")
                .unwrap_or("/dns-query").to_string(),
        }),
        _ => Err(invalid("unsupported DNS transport; refusing plaintext fallback")),
    }
}

pub(super) async fn query(server: &str, name: &str, qtype: u16) -> io::Result<DnsAnswer> {
    let upstream = parse(server)?;
    tokio::time::timeout(Duration::from_secs(8), async {
        let packet = build_query(name, qtype);
        match upstream {
            Upstream::Udp(addr) => crate::net::dns_query(addr, name, qtype).await,
            Upstream::Tcp(addr) => exchange(&Upstream::Tcp(addr), addr, &packet).await,
            Upstream::Tls { ref host, port } | Upstream::Https { ref host, port, .. } => {
                let addresses = if let Ok(ip) = host.parse::<IpAddr>() {
                    vec![ip]
                } else {
                    bootstrap(host).await?
                };
                let mut last = invalid("DNS upstream has no address");
                for ip in addresses {
                    match exchange(&upstream, SocketAddr::new(ip, port), &packet).await {
                        Ok(answer) => return Ok(answer),
                        Err(error) => last = error,
                    }
                }
                Err(last)
            }
        }
    }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS upstream timed out"))?
}

async fn bootstrap(host: &str) -> io::Result<Vec<IpAddr>> {
    let mut last = invalid("encrypted DNS bootstrap failed");
    for (server, ip) in [("dns.alidns.com", "223.5.5.5"), ("cloudflare-dns.com", "1.1.1.1")] {
        let upstream = Upstream::Https { host: server.into(), port: 443, path: "/dns-query".into() };
        let address = SocketAddr::new(ip.parse().unwrap(), 443);
        for qtype in [1, 28] {
            let packet = build_query(host, qtype);
            match tokio::time::timeout(Duration::from_secs(2), exchange(&upstream, address, &packet)).await {
                Ok(Ok(answer)) if !answer.addrs.is_empty() => return Ok(answer.addrs),
                Ok(Err(error)) => last = error,
                _ => {},
            }
        }
    }
    Err(last)
}

async fn exchange(upstream: &Upstream, addr: SocketAddr, packet: &[u8]) -> io::Result<DnsAnswer> {
    let stream = crate::net::connect_tcp(addr).await?;
    let mut stream = match upstream {
        Upstream::Tls { host, .. } | Upstream::Https { host, .. } => {
            connect_tls_http1(host, stream, true).await?
        }
        _ => stream,
    };
    let response = if let Upstream::Https { host, port, path } = upstream {
        let authority = if host.contains(':') { format!("[{}]:{}", host, port) } else { format!("{}:{}", host, port) };
        let (mut sender, connection) = hyper::client::conn::handshake(stream).await
            .map_err(|error| io::Error::new(io::ErrorKind::Other, error))?;
        let driver = ConnectionTask(tokio::spawn(async move { let _ = connection.await; }));
        let result = async {
            let request = Request::post(path).header("Host", authority)
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .header("Connection", "close")
                .body(Body::from(packet.to_vec())).map_err(|error| invalid(error.to_string()))?;
            let response = sender.send_request(request).await
                .map_err(|error| io::Error::new(io::ErrorKind::Other, error))?;
            if response.status() != 200 || response.headers().get("content-type")
                .and_then(|v| v.to_str().ok()).map(|v| v.split(';').next().unwrap_or("").trim())
                != Some("application/dns-message") {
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
        }.await;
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

    #[test]
    fn parses_encrypted_transports_and_rejects_unsupported_urls() {
        assert_eq!(parse("tls://dns.example:8853").unwrap(), Upstream::Tls { host: "dns.example".into(), port: 8853 });
        assert_eq!(parse("https://dns.example/dns-query?x=1").unwrap(), Upstream::Https {
            host: "dns.example".into(), port: 443, path: "/dns-query?x=1".into(),
        });
        for value in ["http://1.1.1.1/dns-query", "quic://1.1.1.1", "https://user@dns.example/path", "https://dns.example/#h3"] {
            assert!(parse(value).is_err(), "{value}");
        }
    }

    #[tokio::test]
    async fn unsupported_transport_fails_without_a_network_fallback() {
        assert_eq!(query("quic://1.1.1.1", "example.com", 1).await.err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }
}
