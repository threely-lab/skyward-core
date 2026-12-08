use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;
use tokio::task::JoinSet;

use super::service_check::ProbeEnv;
use super::{block_on, ok, route_snapshot, MethodCall};

const CONCURRENCY: usize = 3;
const STAGGER: Duration = Duration::from_millis(800);
const MAX_BODY: i64 = 4096;

pub(super) fn handle(call: &MethodCall) -> Vec<u8> {
    #[derive(Deserialize, Default)]
    struct Params {
        #[serde(rename = "proxy-name")]
        proxy_name: String,
        urls: Vec<String>,
        timeout: i64,
    }
    let params: Params = serde_json::from_value(call.arguments.clone()).unwrap_or_default();
    let future = async move {
        let (_, version) = route_snapshot().await;
        let epoch = crate::runtime_state::core_epoch();
        let timeout = Duration::from_millis(if params.timeout > 0 {
            params.timeout as u64
        } else {
            6000
        });
        let engine = crate::runtime_state::engine().await;
        let answer = match engine.as_ref() {
            Some(engine) => {
                let env = Arc::new(ProbeEnv::new(engine.clone(), params.proxy_name, timeout));
                lookup(env, params.urls, timeout).await
            }
            None => None,
        };
        match answer {
            Some((url, body, delay)) => json!({
                "url": url, "body": body, "delay": delay, "chains": [],
                "geo": public_ip(&body).and_then(|ip| engine.as_ref().map(|engine| engine.geo.lookup(ip))),
                "core-epoch": epoch, "picks-version": version,
            }),
            None => json!({
                "url": "", "body": "", "delay": -2i64,
                "chains": [], "error": "probe failed",
                "core-epoch": epoch, "picks-version": version,
            }),
        }
    };
    ok(
        &call.id,
        block_on(future).unwrap_or_else(|_| json!({"error": "probe failed"})),
    )
}

async fn lookup(
    env: Arc<ProbeEnv>,
    urls: Vec<String>,
    timeout: Duration,
) -> Option<(String, String, i64)> {
    tokio::time::timeout(timeout, async move {
        let mut urls = urls.into_iter().peekable();
        let mut pending = JoinSet::new();
        let mut stagger = tokio::time::interval_at(tokio::time::Instant::now() + STAGGER, STAGGER);
        stagger.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        start_source(&mut pending, env.clone(), urls.next()?);
        loop {
            tokio::select! {
                answer = pending.join_next() => {
                    if let Some(Ok(Some(answer))) = answer {
                        return Some(answer);
                    }
                    if let Some(url) = urls.next() {
                        start_source(&mut pending, env.clone(), url);
                    }
                    if pending.is_empty() {
                        return None;
                    }
                }
                _ = stagger.tick(), if pending.len() < CONCURRENCY && urls.peek().is_some() => {
                    if let Some(url) = urls.next() {
                        start_source(&mut pending, env.clone(), url);
                    }
                }
            }
        }
    })
    .await
    .ok()
    .flatten()
}

fn start_source(
    pending: &mut JoinSet<Option<(String, String, i64)>>,
    env: Arc<ProbeEnv>,
    url: String,
) {
    pending.spawn(async move {
        let (status, body, delay) = env.get_response(&url, MAX_BODY).await?;
        (status == 200 && mentions_public_ip(&body)).then_some((url, body, delay))
    });
}

fn mentions_public_ip(body: &str) -> bool {
    public_ip(body).is_some()
}

fn public_ip(body: &str) -> Option<IpAddr> {
    body.split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != ':')
        .filter_map(|token| token.parse::<IpAddr>().ok())
        .find(|ip| {
            let ip = *ip;
            let ip = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
                _ => ip,
            };
            match ip {
                IpAddr::V4(v4) => {
                    let octets = v4.octets();
                    !v4.is_unspecified()
                        && !v4.is_loopback()
                        && !v4.is_private()
                        && !v4.is_link_local()
                        && !v4.is_multicast()
                        && !v4.is_broadcast()
                        && !(octets[0] == 100 && (64..=127).contains(&octets[1]))
                }
                IpAddr::V6(v6) => {
                    !v6.is_unspecified()
                        && !v6.is_loopback()
                        && !v6.is_multicast()
                        && !v6.is_unique_local()
                        && !v6.is_unicast_link_local()
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TrafficStats;
    use crate::config::Config;
    use crate::tunnel::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn environment(timeout: Duration) -> Arc<ProbeEnv> {
        let engine = Engine::new(
            Config::default(),
            Arc::new(TrafficStats::default()),
            std::path::Path::new("."),
        )
        .await;
        Arc::new(ProbeEnv::new(Arc::new(engine), "DIRECT".into(), timeout))
    }

    async fn source(response: String, delay: Duration) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await;
            tokio::time::sleep(delay).await;
            let _ = stream.write_all(response.as_bytes()).await;
        });
        (url, task)
    }

    fn response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
    }

    #[test]
    fn only_public_addresses_make_a_source_usable() {
        for body in [
            "ip=8.8.8.8\nloc=US",
            r#"{"ip":"2606:4700:4700::1111"}"#,
            "::ffff:8.8.8.8",
        ] {
            assert!(mentions_public_ip(body), "{body}");
        }
        for body in [
            "captcha",
            "127.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!mentions_public_ip(body), "{body}");
        }
    }

    #[tokio::test]
    async fn a_fast_source_wins_without_waiting_for_the_slow_first_source() {
        let timeout = Duration::from_secs(3);
        let env = environment(timeout).await;
        let (slow, slow_task) = source(response("ip=1.1.1.1"), Duration::from_secs(30)).await;
        let (fast, fast_task) = source(response("ip=8.8.8.8"), Duration::ZERO).await;
        let answer = lookup(env, vec![slow, fast.clone()], timeout)
            .await
            .unwrap();
        assert_eq!(answer.0, fast);
        assert_eq!(answer.1, "ip=8.8.8.8");
        slow_task.abort();
        fast_task.await.unwrap();
    }

    #[tokio::test]
    async fn an_invalid_200_response_does_not_prevent_fallback() {
        let timeout = Duration::from_secs(3);
        let env = environment(timeout).await;
        let (invalid, invalid_task) = source(response("captcha"), Duration::ZERO).await;
        let (valid, valid_task) = source(response(r#"{"ip":"8.8.8.8"}"#), Duration::ZERO).await;
        let answer = lookup(env, vec![invalid, valid.clone()], timeout)
            .await
            .unwrap();
        assert_eq!(answer.0, valid);
        invalid_task.await.unwrap();
        valid_task.await.unwrap();
    }

    #[tokio::test]
    async fn redirects_and_chunked_bodies_keep_the_original_source_url() {
        let timeout = Duration::from_secs(3);
        let env = environment(timeout).await;
        let body = "ip=8.8.8.8";
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body.len(),
            body
        );
        let (target, target_task) = source(chunked, Duration::ZERO).await;
        let redirect = format!(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n",
            target
        );
        let (original, original_task) = source(redirect, Duration::ZERO).await;
        let answer = lookup(env, vec![original.clone()], timeout).await.unwrap();
        assert_eq!(answer.0, original);
        assert_eq!(answer.1, body);
        original_task.await.unwrap();
        target_task.await.unwrap();
    }

    #[tokio::test]
    async fn all_sources_share_one_deadline() {
        let env = environment(Duration::from_secs(30)).await;
        let (slow, task) = source(response("ip=8.8.8.8"), Duration::from_secs(30)).await;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            lookup(env, vec![slow; 8], Duration::from_millis(50)),
        )
        .await;
        assert!(result.unwrap().is_none());
        task.abort();
    }

    #[tokio::test]
    async fn https_is_not_downgraded_to_plain_http() {
        let timeout = Duration::from_secs(3);
        let env = environment(timeout).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0; 3];
            stream.read_exact(&mut prefix).await.unwrap();
            prefix
        });
        assert!(lookup(env, vec![url], timeout).await.is_none());
        let prefix = server.await.unwrap();
        assert_eq!(prefix[0], 0x16);
        assert_eq!(prefix[1], 0x03);
    }
}
