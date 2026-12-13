use std::sync::Arc;
use std::time::Duration;

use skyward_core::{config::Config, inbound, runtime_state, AppState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

#[tokio::test]
async fn established_connect_outlives_the_listener_and_releases_its_profile() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = Config::from_str("rules: ['MATCH,DIRECT']").unwrap();
        let engine = runtime_state::apply_config(config, "old.yaml".into(), ".".into()).await;
        let geo = Arc::downgrade(&engine.geo);
        let tracker = engine.connections.clone();
        let state = Arc::new(AppState {
            traffic: engine.traffic.clone(),
            engine: RwLock::new(engine),
            config_path: RwLock::new("old.yaml".into()),
        });
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = origin.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let task = tokio::spawn(inbound::serve_mixed(listener, state));
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(format!("CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\n\r\n").as_bytes()).await.unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            response.push(client.read_u8().await.unwrap());
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let (mut remote, _) = origin.accept().await.unwrap();
        client.write_u8(10).await.unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), 10);

        let config = Config::from_str("rules: ['MATCH,REJECT']").unwrap();
        let active = runtime_state::apply_config(config, "new.yaml".into(), ".".into()).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(geo.upgrade().is_none(), "accepted connection pinned the previous profile");
        client.write_u8(11).await.unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), 11);
        remote.write_u8(12).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 12);
        let totals = active.traffic.snapshot();
        assert_eq!((totals.up, totals.down), (2, 1));
        assert_eq!(tracker.close_all().await, 1);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }).await.expect("CONNECT stopped relaying or failed to close");
}
