#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use skyward_core::config::Config;
use skyward_core::runtime_state;
use skyward_core::tun::{runtime, udp, TunConfig, TunDevice};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, Notify};
use tokio::time::timeout;

#[tokio::test]
async fn running_tun_releases_old_geo_and_routes_new_sessions_after_reload() {
    let config = Config::from_str("rules: ['MATCH,REJECT']").unwrap();
    let engine = runtime_state::apply_config(config, "old.yaml".into(), ".".into()).await;
    let old_geo = Arc::downgrade(&engine.geo);
    let (device, peer) = UnixStream::pair().unwrap();
    device.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
    let cancel = Arc::new(Notify::new());
    let (ready, started) = oneshot::channel();
    let task = tokio::spawn(runtime::run(
        TunDevice::new(device, 1500),
        TunConfig::default(),
        engine,
        Arc::new(Notify::new()),
        cancel.clone(),
        Some(ready),
    ));
    started.await.unwrap();

    let config = Config::from_str("rules: ['MATCH,DIRECT']").unwrap();
    let active = runtime_state::apply_config(config, "new.yaml".into(), ".".into()).await;
    assert!(old_geo.upgrade().is_none(), "idle TUN pinned the startup profile");
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = sink.local_addr().unwrap();
    let packet = udp::build_udp_reply(
        "192.0.2.1".parse().unwrap(), 40123, dst.ip(), dst.port(), b"new profile",
    );
    peer.write_all(&packet).await.unwrap();
    let mut buf = [0; 32];
    let (n, addr) = timeout(Duration::from_secs(3), sink.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"new profile");
    let geo = Arc::downgrade(&active.geo);
    let tracker = active.connections.clone();
    drop(active);
    let config = Config::from_str("rules: ['MATCH,REJECT']").unwrap();
    runtime_state::apply_config(config, "next.yaml".into(), ".".into()).await;
    assert!(geo.upgrade().is_none(), "established UDP session pinned the old profile");
    peer.write_all(&packet).await.unwrap();
    let (n, same_addr) = timeout(Duration::from_secs(3), sink.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(same_addr, addr);
    assert_eq!(&buf[..n], b"new profile");
    sink.send_to(b"pong", addr).await.unwrap();
    timeout(Duration::from_secs(3), peer.read_exact(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[28..], b"pong");
    assert_eq!(tracker.close_all().await, 1);
    cancel.notify_one();
    task.await.unwrap();
}
