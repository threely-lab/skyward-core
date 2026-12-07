//! Bounded HTTP/HTTPS downloads for providers and Geo databases.

use std::io;

use hyper::body::HttpBody;

use crate::adapter::tls::connect_tls_http1;
use crate::adapter::BoxedStream;
use crate::common::TargetAddr;
use crate::tunnel::Engine;

/// Body cap for normal downloads (subscriptions, providers).
pub const MAX_BODY: usize = 16 * 1024 * 1024;
/// Body cap for large GeoX downloads (a few MB each).
pub const MAX_BODY_LARGE: usize = 64 * 1024 * 1024;

pub async fn fetch_url(url: &str) -> io::Result<Vec<u8>> {
    // Hard cap the whole download so a dead upstream cannot stall core startup.
    fetch_url_timeout(url, Duration::from_secs(3), MAX_BODY).await
}

pub async fn fetch_geo(url: &str, engine: &Engine, proxy: &str) -> io::Result<Vec<u8>> {
    tokio::time::timeout(
        Duration::from_secs(90),
        fetch_redirects(url, MAX_BODY_LARGE, Some((engine, proxy))),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "geo download timed out"))?
}

pub async fn fetch_url_timeout(
    url: &str,
    timeout: Duration,
    max_body: usize,
) -> io::Result<Vec<u8>> {
    match tokio::time::timeout(timeout, fetch_url_inner(url, max_body)).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "download timed out")),
    }
}

use std::time::Duration;

async fn fetch_url_inner(url: &str, max_body: usize) -> io::Result<Vec<u8>> {
    fetch_redirects(url, max_body, None).await
}

async fn fetch_redirects(
    url: &str,
    max_body: usize,
    route: Option<(&Engine, &str)>,
) -> io::Result<Vec<u8>> {
    let mut current = url.to_string();
    for _ in 0..6 {
        match fetch_once(&current, max_body, route).await? {
            Download::Body(body) => return Ok(body),
            Download::Redirect(next) => current = next,
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "too many redirects"))
}

enum Download {
    Body(Vec<u8>),
    Redirect(String),
}

async fn fetch_once(
    url: &str,
    max_body: usize,
    route: Option<(&Engine, &str)>,
) -> io::Result<Download> {
    let uri: hyper::Uri = url.parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid URL"))?;
    let scheme = uri.scheme_str().unwrap_or("");
    let use_tls = match scheme {
        "http" => false,
        "https" => true,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported URL scheme")),
    };
    let authority = uri.authority().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing URL host"))?.as_str();
    if authority.contains('@') || url.contains('#') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported URL credentials or fragment"));
    }
    let host = uri.host().unwrap_or("").trim_start_matches('[').trim_end_matches(']').to_string();
    let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
    let path = uri.path_and_query().map(|p| p.as_str()).filter(|p| !p.is_empty()).unwrap_or("/");

    let tcp = if let Some((engine, proxy)) = route {
        let target = match host.parse() {
            Ok(ip) => TargetAddr::Ip(ip, port),
            Err(_) => TargetAddr::Domain(host.clone(), port),
        };
        engine.dial_named(proxy, &target).await?
    } else {
        let mut last_error = None;
        let mut tcp = None;
        let addresses = crate::net::resolve_socket_addrs(&host, port).await?;
        for addr in addresses {
            match crate::net::connect_tcp(addr).await {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(e) => last_error = Some(e),
            }
        }
        tcp.ok_or_else(|| last_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address")))?
    };
    let stream: BoxedStream = if use_tls {
        // Downloads (subscriptions, GeoX, providers) are always verified.
        connect_tls_http1(&host, tcp, true).await?
    } else {
        tcp
    };

    let (mut sender, connection) = hyper::client::conn::Builder::new()
        .http1_max_buf_size(64 * 1024)
        .handshake(stream).await.map_err(invalid_http)?;
    let _driver = ConnectionTask(tokio::spawn(async move { let _ = connection.await; }));
    let request = hyper::Request::get(path)
        .header("Host", authority)
        .header("User-Agent", "skyward-core")
        .header("Connection", "close")
        .body(hyper::Body::empty()).map_err(invalid_http)?;
    let response = sender.send_request(request).await.map_err(invalid_http)?;
    let status = response.status().as_u16();
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let location = response.headers().get("location").and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "redirect without location"))?;
        return Ok(Download::Redirect(redirect_url(&uri, location)?));
    }
    if status != 200 {
        return Err(io::Error::new(io::ErrorKind::Other, format!("HTTP {}", status)));
    }
    let mut body = response.into_body();
    if body.size_hint().lower() > max_body as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "response body too large"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(invalid_http)?;
        if chunk.len() > max_body.saturating_sub(bytes.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "response body too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Download::Body(bytes))
}

fn redirect_url(uri: &hyper::Uri, location: &str) -> io::Result<String> {
    let scheme = uri.scheme_str().unwrap_or("http");
    let authority = uri.authority().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing URL host"))?;
    let next = if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else if location.starts_with("//") {
        format!("{}:{}", scheme, location)
    } else if location.starts_with('/') {
        format!("{}://{}{}", scheme, authority, location)
    } else if location.starts_with('?') {
        format!("{}://{}{}{}", scheme, authority, uri.path(), location)
    } else {
        let path = uri.path();
        let directory = &path[..=path.rfind('/').unwrap_or(0)];
        format!("{}://{}{}{}", scheme, authority, directory, location)
    };
    if scheme == "https" && !next.starts_with("https://") {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "HTTPS downgrade rejected"));
    }
    Ok(next)
}

fn invalid_http(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

struct ConnectionTask(tokio::task::JoinHandle<()>);

impl Drop for ConnectionTask {
    fn drop(&mut self) { self.0.abort(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A server that declares a chunk larger than the cap. The client must
    /// reject the size *before* allocating it, rather than OOM-aborting.
    #[tokio::test]
    async fn rejects_oversized_chunk_without_allocating() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = vec![0u8; 1024];
            let _ = socket.read(&mut req).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n")
                .await
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{}/x", port);
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            fetch_url_inner(&url, MAX_BODY),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "oversized chunk must be rejected");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        server.abort();
    }

    /// A server that never stops sending bytes must be cut off at max_body.
    #[tokio::test]
    async fn caps_uncapped_response_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = vec![0u8; 1024];
            let _ = socket.read(&mut req).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n")
                .await
                .unwrap();
            let block = vec![b'x'; 64 * 1024];
            // More than the 4 KiB cap below, in small writes.
            for _ in 0..8 {
                if socket.write_all(&block).await.is_err() {
                    break;
                }
            }
        });
        let url = format!("http://127.0.0.1:{}/x", port);
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            fetch_url_inner(&url, 4096),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "body over max_body must be rejected");
        server.abort();
    }

    async fn source(response: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = socket.read(&mut request).await;
            let _ = socket.write_all(&response).await;
        });
        (url, server)
    }

    #[tokio::test]
    async fn follows_release_redirects_and_preserves_queries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for path in ["/release", "/signed?token=example"] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                let size = socket.read(&mut request).await.unwrap();
                assert!(String::from_utf8_lossy(&request[..size]).starts_with(&format!("GET {path} HTTP/1.1\r\n")));
                let response = if path == "/release" {
                    "HTTP/1.1 302 Found\r\nLocation: /signed?token=example\r\nContent-Length: 0\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ndat"
                };
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        assert_eq!(fetch_url(&format!("http://{address}/release")).await.unwrap(), b"dat");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn incomplete_and_malformed_bodies_cannot_replace_geo_files() {
        for response in [
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ncut",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ndatXX0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ndat\r\n0\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: invalid\r\n\r\ndat",
        ] {
            let (url, server) = source(response.as_bytes().to_vec()).await;
            assert!(fetch_url(&url).await.is_err());
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn bootstrap_download_uses_explicit_route_while_geo_rules_are_blocked() {
        use crate::common::TrafficStats;
        let (url, server) = source(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ndat".to_vec()).await;
        let config = crate::config::Config::from_str("rules: ['GEOSITE,cn,DIRECT', 'MATCH,REJECT']").unwrap();
        let engine = Engine::new(config, std::sync::Arc::new(TrafficStats::default()), std::path::Path::new(".")).await;
        assert_eq!(engine.decide(&TargetAddr::Domain("bootstrap.example".into(), 443)).await, "REJECT");
        assert_eq!(fetch_geo(&url, &engine, "DIRECT").await.unwrap(), b"dat");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_urls_are_rejected_before_dialing() {
        for url in ["file:///etc/passwd", "http://user@127.0.0.1/", "http://127.0.0.1/\r\nInjected: yes", "https://127.0.0.1/#fragment"] {
            assert_eq!(fetch_url(url).await.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn redirects_preserve_signed_urls_and_reject_tls_downgrades() {
        let uri = "https://example.com/releases/geoip.dat?old=1".parse().unwrap();
        for (location, expected) in [
            ("?token=2", "https://example.com/releases/geoip.dat?token=2"),
            ("//cdn.example.com/signed", "https://cdn.example.com/signed"),
            ("next.dat", "https://example.com/releases/next.dat"),
        ] {
            assert_eq!(redirect_url(&uri, location).unwrap(), expected);
        }
        assert_eq!(redirect_url(&uri, "http://example.com/geoip.dat").unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
