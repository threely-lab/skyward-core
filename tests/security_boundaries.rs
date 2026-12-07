use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use skyward_core::common::{TargetAddr, TrafficStats};
use skyward_core::config::Config;
use skyward_core::tunnel::Engine;
use skyward_core::AppState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Task(tokio::task::JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn proxy() -> (std::net::SocketAddr, Task) {
    let config =
        Config::from_str("authentication: ['user:password']\nrules: ['MATCH,DIRECT']\n").unwrap();
    let traffic = Arc::new(TrafficStats::default());
    let engine = Engine::new(config, traffic.clone(), Path::new(".")).await;
    let state = Arc::new(AppState::new(engine, "config.yaml".into(), traffic));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (
        addr,
        Task(tokio::spawn(skyward_core::inbound::serve_mixed(
            listener, state,
        ))),
    )
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() < 65536);
        }
        bytes
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn mixed_listener_rejects_unauthenticated_http_and_socks() {
    let (addr, _task) = proxy().await;
    let mut http = TcpStream::connect(addr).await.unwrap();
    http.write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    assert!(read_head(&mut http).await.starts_with(b"HTTP/1.1 407"));
    let mut socks = TcpStream::connect(addr).await.unwrap();
    socks.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    socks.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 255]);
    let mut socks = TcpStream::connect(addr).await.unwrap();
    socks.write_all(&[5, 2, 0, 2]).await.unwrap();
    socks.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 2]);
    socks.write_all(b"\x01\x04user\x05wrong").await.unwrap();
    socks.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [1, 1]);
}

#[tokio::test]
async fn authenticated_http_strips_credentials_before_origin_forwarding() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = target.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let header = String::from_utf8(read_head(&mut stream).await).unwrap();
        assert!(header.starts_with("GET /test HTTP/1.1"));
        assert!(!header.to_ascii_lowercase().contains("proxy-authorization"));
        assert!(!header.contains("dXNlcjpwYXNzd29yZA=="));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            .await
            .unwrap();
    });
    let (addr, _task) = proxy().await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(format!("GET http://{origin}/test HTTP/1.1\r\nHost: {origin}\r\nProxy-Authorization: Basic dXNlcjpwYXNzd29yZA==\r\n\r\n").as_bytes()).await.unwrap();
    assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 200"));
    target_task.await.unwrap();
}

#[tokio::test]
async fn authenticated_socks_still_relays_traffic() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = target.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let byte = stream.read_u8().await.unwrap();
        stream.write_u8(byte).await.unwrap();
    });
    let (addr, _task) = proxy().await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&[5, 1, 2]).await.unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 2]);
    client.write_all(b"\x01\x04user\x08password").await.unwrap();
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [1, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&origin.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut connected = [0; 10];
    client.read_exact(&mut connected).await.unwrap();
    assert_eq!(connected[1], 0);
    client.write_u8(42).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), client.read_u8())
            .await
            .unwrap()
            .unwrap(),
        42
    );
    target_task.await.unwrap();
}

#[tokio::test]
async fn empty_proxy_group_never_dials_the_target_directly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Config::from_str("proxy-groups:\n  - name: Empty\n    type: select\n    proxies: []\nrules: ['MATCH,Empty']\n").unwrap();
    let engine = Engine::new(config, Arc::new(TrafficStats::default()), Path::new(".")).await;
    assert!(engine
        .dial(&TargetAddr::Ip(addr.ip(), addr.port()))
        .await
        .is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn http_provider_is_fetched_on_first_install_and_cached() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        let body = "proxies:\n  - name: Downloaded\n    type: socks5\n    server: 127.0.0.1\n    port: 9\n";
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    let dir = std::env::temp_dir().join(format!("skyward-subscription-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = Config::from_str(&format!("proxy-providers:\n  Remote:\n    type: http\n    url: http://{addr}/subscription\n    path: cache/provider.yaml\n")).unwrap();
    let providers =
        skyward_core::adapter::provider::ProxyProviderRegistry::load(&config, &dir).await;
    assert_eq!(providers.all_outbounds().len(), 1);
    assert_eq!(providers.all_outbounds()[0].0, "Downloaded");
    assert!(dir.join("cache/provider.yaml").is_file());
    server.await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
