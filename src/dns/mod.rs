//! Cached DNS resolution with explicit UDP/TCP and authenticated DoH/DoT upstreams.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

use crate::config::DnsConfig;

mod upstream;

static SHARED: OnceLock<Resolver> = OnceLock::new();

/// Clear the fallback resolver's cache (used before any config exists).
pub fn clear_shared_cache() {
    if let Some(shared) = SHARED.get() {
        shared.clear_cache();
    }
}

/// Point the fallback resolver at these nameservers and flush its cache.
pub fn set_shared_nameservers(servers: Vec<String>) -> bool {
    SHARED
        .get_or_init(|| Resolver::new(DnsConfig::default()))
        .set_nameservers(servers)
}

/// Accept `host`, `host:port` or a bare IP; reject URLs and other schemes.
/// The `dns` event payload the App's DNS page decodes as `DnsQuery`.
/// Kept pure so tests can check the shape without a JNI listener.
#[allow(clippy::too_many_arguments)]
fn dns_event_json(
    host: &str,
    qtype: &str,
    initiator: &str,
    upstream: &str,
    cached: bool,
    answers: &[IpAddr],
    rcode: &str,
    error: &str,
    delay_ms: i64,
    time: &str,
) -> serde_json::Value {
    serde_json::json!({
        "type": "dns",
        "data": {
            "domain": host,
            "type": qtype,
            "initiator": initiator,
            "upstream": upstream,
            "cached": cached,
            "answers": answers.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            "rcode": rcode,
            "error": error,
            "delay": delay_ms,
            "time": time,
        },
    })
}

fn v4_only(addrs: &[IpAddr]) -> Vec<IpAddr> {
    addrs.iter().filter(|a| a.is_ipv4()).copied().collect()
}

fn v6_only(addrs: &[IpAddr]) -> Vec<IpAddr> {
    addrs.iter().filter(|a| a.is_ipv6()).copied().collect()
}

/// Resolve through the core's protected DNS path. The system resolver must not
/// be used here: once the VPN is up it forwards queries to the TUN address and
/// the lookup loops back into the tunnel we are hosting.
/// Resolve through the engine's DNS resolver when a config is loaded, so the
/// user's custom nameserver is honored on the DIRECT path. Fall back to the
/// default protected resolver before any config exists.
pub async fn resolve_host(host: &str) -> std::io::Result<Vec<IpAddr>> {
    resolve_host_with(host, "proxy").await
}

/// Dial-path lookup with an explicit initiator for the DNS page:
/// "proxy" for proxy-server dials, "direct" for direct dials.
pub async fn resolve_host_with(
    host: &str,
    initiator: &'static str,
) -> std::io::Result<Vec<IpAddr>> {
    if let Some(engine) = crate::runtime_state::engine().await {
        return engine.resolver.resolve_with(host, initiator).await;
    }
    SHARED
        .get_or_init(|| Resolver::new(DnsConfig::default()))
        .resolve_with(host, initiator)
        .await
}

#[derive(Debug)]
struct Entry {
    expires: Instant,
    addrs: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct Resolver {
    cache: Arc<Mutex<HashMap<String, Entry>>>,
    generation: Arc<AtomicU64>,
    ttl: Duration,
    // Behind a lock so updateDns can replace the nameservers on the live
    // engine's resolver (which is shared behind an Arc, no &mut available).
    config: Arc<RwLock<DnsConfig>>,
    system_servers: Arc<RwLock<Vec<String>>>,
}

impl Resolver {
    pub fn new(config: DnsConfig) -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
            generation: Arc::new(AtomicU64::new(0)),
            ttl: Duration::from_secs(60),
            config: Arc::new(RwLock::new(config)),
            system_servers: Arc::new(RwLock::new(SHARED.get()
                .map(|resolver| resolver.system_servers.read().unwrap().clone())
                .unwrap_or_default())),
        }
    }

    /// Drop every cached answer (clearDnsCache). The next lookup re-queries.
    pub fn clear_cache(&self) {
        let mut cache = self.cache.lock().unwrap();
        self.generation.fetch_add(1, Ordering::Relaxed);
        cache.clear();
    }

    /// Update the device's `system` upstream without replacing profile DNS.
    pub fn set_nameservers(&self, servers: Vec<String>) -> bool {
        let mut current = self.system_servers.write().unwrap();
        let changed = *current != servers;
        *current = servers;
        self.clear_cache();
        changed
    }

    pub async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        // Dial-path lookups feed a proxy (or direct) connection.
        self.resolve_with(host, "proxy").await
    }

    /// Rule-decision lookups (GEOIP / IP-CIDR matching needs the address
    /// before the outbound is chosen).
    pub async fn resolve_first(&self, host: &str) -> std::io::Result<IpAddr> {
        self.resolve_with(host, "rule")
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "empty DNS answer"))
    }

    async fn resolve_with(
        &self,
        host: &str,
        initiator: &'static str,
    ) -> std::io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let started = std::time::Instant::now();
        if let Some(addrs) = self.cached(host) {
            // A cache hit is still a query for the DNS page (Go reports
            // cached records too), split by family so each row shows its
            // own type and answers.
            self.emit(host, "A", initiator, "", true, &v4_only(&addrs), "NOERROR", "", 0);
            self.emit(
                host,
                "AAAA",
                initiator,
                "",
                true,
                &v6_only(&addrs),
                "NOERROR",
                "",
                0,
            );
            return Ok(addrs);
        }

        let generation = self.generation.load(Ordering::Relaxed);
        let proxy_dial = crate::net::in_dns_proxy_dial();
        let bootstrap_servers = Arc::new(self.config.read().unwrap().default_nameserver.clone());
        let servers = if proxy_dial {
            self.direct_upstreams(&bootstrap_servers)
        } else {
            self.upstreams()
        };
        let mut failure = "no usable DNS upstreams (system DNS has not been supplied)".to_string();
        let mut addrs = Vec::new();
        let mut pending = JoinSet::new();
        for qtype in [1u16, 28u16] {
            for server in &servers {
                let server = server.clone();
                let host = host.to_string();
                let bootstrap_servers = bootstrap_servers.clone();
                let chain = crate::net::DIAL_CHAIN.try_with(Clone::clone).ok();
                pending.spawn(async move {
                    let query = upstream::query(&server, &host, qtype, &bootstrap_servers);
                    let query = async move {
                        match chain {
                            Some(chain) => crate::net::DIAL_CHAIN.scope(chain, query).await,
                            None => query.await,
                        }
                    };
                    let answer = if proxy_dial {
                        crate::net::DNS_PROXY_DIAL.scope((), query).await
                    } else {
                        query.await
                    };
                    (qtype, server, answer)
                });
            }
        }
        let mut resolved = [false; 2];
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
            let Some(Ok((qtype, server, answer))) = answer else {
                if pending.is_empty() {
                    break;
                }
                continue;
            };
            let family = usize::from(qtype == 28);
            if resolved[family] {
                continue;
            }
            let qname = if qtype == 1 { "A" } else { "AAAA" };
            let (found, rcode, error) = match answer {
                Ok(answer) => {
                    let found = if qtype == 1 { v4_only(&answer.addrs) } else { v6_only(&answer.addrs) };
                    if found.is_empty() {
                        failure = format!("{} returned no {} records", answer.rcode, qname);
                    }
                    (found, answer.rcode, String::new())
                }
                Err(error) => {
                    failure = format!("{server}: {error}");
                    (Vec::new(), String::new(), failure.clone())
                }
            };
            let delay = started.elapsed().as_millis() as i64;
            self.emit(host, qname, initiator, &server, false, &found, &rcode, &error, delay);
            if !found.is_empty() {
                resolved[family] = true;
                addrs.extend(found);
                deadline.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(100));
                if resolved.iter().all(|resolved| *resolved) {
                    break;
                }
            }
        }
        drop(pending);
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no DNS answer for {}: {}", host, failure),
            ));
        }

        addrs.sort_by_key(IpAddr::is_ipv6);
        let mut cache = self.cache.lock().unwrap();
        if generation == self.generation.load(Ordering::Relaxed) {
            cache.insert(
                host.to_string(),
                Entry {
                    expires: Instant::now() + self.ttl,
                    addrs: addrs.clone(),
                },
            );
        }
        Ok(addrs)
    }

    /// One row for the App's DNS page, mirroring Go's `newDnsQuery`: the
    /// page was always empty because the kernel never sent `dns` events.
    /// A no-op without an event listener.
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        host: &str,
        qtype: &str,
        initiator: &str,
        upstream: &str,
        cached: bool,
        answers: &[IpAddr],
        rcode: &str,
        error: &str,
        delay_ms: i64,
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let event = dns_event_json(
            host,
            qtype,
            initiator,
            upstream,
            cached,
            answers,
            rcode,
            error,
            delay_ms,
            &crate::tunnel::connection::iso8601(now),
        );
        crate::jni::emit_event_json(&event.to_string());
    }

    fn upstreams(&self) -> Vec<String> {
        let config = self.config.read().unwrap();
        if config.nameserver.is_empty() && config.fallback.is_empty() {
            return vec!["https://223.5.5.5/dns-query".into(), "https://1.1.1.1/dns-query".into()];
        }
        config.nameserver.iter().chain(&config.fallback).flat_map(|server| {
            if matches!(server.as_str(), "system" | "system://") {
                self.system_servers.read().unwrap().clone()
            } else {
                vec![server.clone()]
            }
        }).collect()
    }

    /// Upstreams usable while a DNS-over-proxy dial resolves the proxy's own
    /// server: every configured upstream that is not itself routed through a
    /// proxy, else the bootstrap and system servers, else the built-in
    /// encrypted defaults. Never returns a proxied upstream.
    fn direct_upstreams(&self, bootstrap: &[String]) -> Vec<String> {
        let direct: Vec<String> = self
            .upstreams()
            .into_iter()
            .filter(|server| upstream::proxy_name(server).is_none())
            .collect();
        if !direct.is_empty() {
            return direct;
        }
        let mut fallback: Vec<String> = bootstrap
            .iter()
            .filter(|server| upstream::proxy_name(server).is_none())
            .cloned()
            .collect();
        fallback.extend(self.system_servers.read().unwrap().iter().cloned());
        if fallback.is_empty() {
            fallback = vec![
                "https://223.5.5.5/dns-query".into(),
                "https://1.1.1.1/dns-query".into(),
            ];
        }
        fallback
    }

    pub(crate) fn diagnostic_summary(&self) -> String {
        let config = self.config.read().unwrap();
        format!(
            "nameserver={:?}, fallback={:?}, default-nameserver={:?}, system={:?}",
            config.nameserver, config.fallback, config.default_nameserver,
            self.system_servers.read().unwrap()
        )
    }

    fn cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        let cache = self.cache.lock().unwrap();
        match cache.get(host) {
            Some(entry) if entry.expires > Instant::now() => Some(entry.addrs.clone()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    fn dns_response(query: &[u8], bytes: &[u8]) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2..4].copy_from_slice(&[0x81, 0x80]);
        if !bytes.is_empty() {
            response[6..8].copy_from_slice(&[0, 1]);
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&query[query.len() - 4..query.len() - 2]);
            response.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            response.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            response.extend_from_slice(bytes);
        }
        response
    }

    async fn dns_server(answers: &[(u16, &[u8])]) -> (String, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap().to_string();
        let answers: Vec<(u16, Vec<u8>)> = answers.iter().map(|(qtype, bytes)| (*qtype, bytes.to_vec())).collect();
        let task = tokio::spawn(async move {
            let mut buffer = [0; 512];
            loop {
                let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let qtype = u16::from_be_bytes([buffer[size - 4], buffer[size - 3]]);
                let Some((_, bytes)) = answers.iter().find(|(kind, _)| *kind == qtype) else { continue };
                let response = dns_response(&buffer[..size], bytes);
                socket.send_to(&response, peer).await.unwrap();
            }
        });
        (address, task)
    }

    #[tokio::test]
    async fn a_silent_upstream_or_address_family_does_not_block_a_usable_answer() {
        for (qtype, bytes, expected) in [
            (1, vec![192, 0, 2, 1], "192.0.2.1"),
            (28, "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets().to_vec(), "2001:db8::1"),
        ] {
            let (silent, silent_task) = dns_server(&[]).await;
            let (live, live_task) = dns_server(&[(qtype, &bytes)]).await;
            let mut config = DnsConfig::default();
            config.nameserver = vec![silent, live];
            let resolver = Resolver::new(config);
            let result = tokio::time::timeout(Duration::from_secs(1), resolver.resolve("example.invalid")).await;
            silent_task.abort();
            live_task.abort();
            assert_eq!(result.unwrap().unwrap(), vec![expected.parse::<IpAddr>().unwrap()]);
        }
    }

    #[tokio::test]
    async fn proxied_dns_dial_resolves_its_server_without_proxied_upstreams() {
        // Only the proxied upstream is configured: resolving the proxy's own
        // server inside a DNS-over-proxy dial must fall back to the bootstrap
        // server instead of dialing the proxy again (which recursed until OOM).
        let (live, task) = dns_server(&[(1, &[192, 0, 2, 7])]).await;
        let config: DnsConfig = serde_yaml::from_str(&format!(
            "nameserver: ['https://8.8.8.8/dns-query#Proxy']\n\
             default-nameserver: ['{live}']\n"
        ))
        .unwrap();
        let resolver = Resolver::new(config);
        assert_eq!(resolver.direct_upstreams(&[live.clone()]), vec![live.clone()]);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            crate::net::DNS_PROXY_DIAL.scope((), resolver.resolve("proxy.skyward.invalid")),
        )
        .await;
        task.abort();
        assert_eq!(result.unwrap().unwrap(), vec!["192.0.2.7".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn proxied_upstream_refuses_to_recurse_inside_a_proxy_dial() {
        let result = crate::net::DNS_PROXY_DIAL
            .scope((), upstream::query("https://8.8.8.8/dns-query#Proxy", "example.invalid", 1, &[]))
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn dual_stack_answers_keep_both_families_and_prefer_ipv4() {
        let ipv6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
        let (server, task) = dns_server(&[(1, &[192, 0, 2, 1]), (28, &ipv6)]).await;
        let mut config = DnsConfig::default();
        config.nameserver = vec![server];
        let resolver = Resolver::new(config);
        let result = resolver.resolve("example.invalid").await;
        task.abort();
        assert_eq!(result.unwrap(), vec!["192.0.2.1".parse::<IpAddr>().unwrap(), "2001:db8::1".parse().unwrap()]);
    }

    async fn configured_bootstrap_reaches_encrypted_upstream(scheme: &str) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (silent, silent_task) = dns_server(&[]).await;
        let (live, live_task) = dns_server(&[(1, &[127, 0, 0, 1])]).await;
        let config: DnsConfig = serde_yaml::from_str(&format!(
            "nameserver: ['{scheme}://bootstrap.skyward.invalid:{port}']\n\
             default-nameserver: ['{silent}', '{live}']\n"
        )).unwrap();
        let resolver = Resolver::new(config);
        let lookup = tokio::spawn(async move { resolver.resolve("example.invalid").await });
        let accepted = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await;
        lookup.abort();
        silent_task.abort();
        live_task.abort();
        assert!(accepted.is_ok(), "{scheme}: configured bootstrap DNS was ignored or blocked by the silent first server/AAAA query");
    }

    #[tokio::test]
    async fn doh_uses_configured_bootstrap_without_waiting_for_a_silent_server() {
        configured_bootstrap_reaches_encrypted_upstream("https").await;
    }

    #[tokio::test]
    async fn dot_uses_configured_bootstrap_without_waiting_for_a_silent_server() {
        configured_bootstrap_reaches_encrypted_upstream("tls").await;
    }

    #[tokio::test]
    async fn empty_records_from_one_upstream_do_not_hide_another_answer() {
        let (empty, empty_task) = dns_server(&[(1, &[]), (28, &[])]).await;
        let (live, live_task) = dns_server(&[(1, &[192, 0, 2, 1]), (28, &[])]).await;
        let mut config = DnsConfig::default();
        config.nameserver = vec![empty];
        config.fallback = vec![live];
        let resolver = Resolver::new(config);
        let result = resolver.resolve("example.invalid").await;
        empty_task.abort();
        live_task.abort();
        assert_eq!(result.unwrap(), vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn a_network_change_does_not_recache_an_old_lookup() {
        let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = old.local_addr().unwrap().to_string();
        let (received, query_received) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let old_task = tokio::spawn(async move {
            let mut buffer = [0; 512];
            loop {
                let (size, peer) = old.recv_from(&mut buffer).await.unwrap();
                if buffer[size - 4..size - 2] != [0, 1] {
                    continue;
                }
                received.send(()).unwrap();
                wait.await.unwrap();
                old.send_to(&dns_response(&buffer[..size], &[192, 0, 2, 1]), peer).await.unwrap();
                return;
            }
        });
        let (new, new_task) = dns_server(&[(1, &[192, 0, 2, 2]), (28, &[])]).await;
        let mut config = DnsConfig::default();
        config.nameserver = vec!["system://".into()];
        let resolver = Resolver::new(config);
        resolver.set_nameservers(vec![address]);
        let lookup = {
            let resolver = resolver.clone();
            tokio::spawn(async move { resolver.resolve("example.invalid").await })
        };
        tokio::time::timeout(Duration::from_secs(1), query_received).await.unwrap().unwrap();
        resolver.set_nameservers(vec![new]);
        release.send(()).unwrap();
        let old_result = tokio::time::timeout(Duration::from_secs(1), lookup).await.unwrap().unwrap().unwrap();
        old_task.await.unwrap();
        assert_eq!(old_result, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert!(resolver.cached("example.invalid").is_none());
        let result = resolver.resolve("example.invalid").await;
        new_task.abort();
        assert_eq!(result.unwrap(), vec!["192.0.2.2".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn concurrent_dns_queries_keep_the_dial_chain() {
        let mut config = DnsConfig::default();
        config.nameserver = vec!["tcp://127.0.0.1:1".into()];
        let resolver = Resolver::new(config);
        let chain = crate::net::DialChain {
            hops: vec![Arc::new(crate::adapter::RejectOutbound::new("blocked"))],
            names: Arc::new(vec!["blocked".into()]),
        };
        let error = crate::net::DIAL_CHAIN.scope(chain, resolver.resolve("example.invalid")).await.unwrap_err();
        assert!(error.to_string().contains("rejected by rule"), "{error}");
    }

    #[test]
    fn encrypted_nameservers_survive_network_changes() {
        let mut config = DnsConfig::default();
        config.nameserver = vec!["https://dns.example/dns-query".into(), "tls://dns.example".into()];
        let expected = config.nameserver.clone();
        let resolver = Resolver::new(config);
        resolver.set_nameservers(vec!["192.0.2.1".into()]);
        assert_eq!(resolver.upstreams(), expected);
        resolver.set_nameservers(Vec::new());
        assert_eq!(resolver.upstreams(), expected);
    }

    #[test]
    fn unsupported_configuration_is_not_replaced_with_public_udp() {
        let mut config = DnsConfig::default();
        config.nameserver = vec!["quic://192.0.2.1".into()];
        let resolver = Resolver::new(config);
        assert_eq!(resolver.upstreams(), vec!["quic://192.0.2.1"]);
        assert!(Resolver::new(DnsConfig::default()).upstreams().iter().all(|s| s.starts_with("https://")));
    }

    #[test]
    fn system_dns_is_used_only_when_explicitly_requested() {
        for alias in ["system", "system://"] {
            for fallback in [false, true] {
                let mut config = DnsConfig::default();
                if fallback {
                    config.fallback = vec![alias.into()];
                } else {
                    config.nameserver = vec![alias.into()];
                }
                let resolver = Resolver::new(config);
                resolver.set_nameservers(vec!["192.0.2.1".into()]);
                assert_eq!(resolver.upstreams(), vec!["192.0.2.1"], "{alias}, fallback={fallback}");
                resolver.set_nameservers(Vec::new());
                assert!(resolver.upstreams().is_empty(), "{alias}, fallback={fallback}");
            }
        }
    }

    #[tokio::test]
    async fn failed_resolution_reports_the_upstream_cause() {
        for (server, cause) in [
            ("system", "system DNS has not been supplied"),
            ("system://", "system DNS has not been supplied"),
            ("quic://192.0.2.1", "unsupported DNS transport"),
        ] {
            let mut config = DnsConfig::default();
            config.nameserver = vec![server.into()];
            let resolver = Resolver::new(config);
            resolver.set_nameservers(Vec::new());
            let error = resolver.resolve("example.invalid").await.unwrap_err();
            assert!(error.to_string().contains(cause), "{error}");
        }
    }

    #[test]
    fn dns_event_json_matches_the_app_model() {
        let addrs: Vec<IpAddr> = vec!["1.2.3.4".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let event = dns_event_json(
            "example.com",
            "A",
            "rule",
            "8.8.8.8:53",
            false,
            &addrs,
            "NOERROR",
            "",
            12,
            "2026-11-28T12:00:00.000Z",
        );
        assert_eq!(event["type"], "dns");
        let data = &event["data"];
        assert_eq!(data["domain"], "example.com");
        assert_eq!(data["type"], "A");
        assert_eq!(data["initiator"], "rule");
        assert_eq!(data["upstream"], "8.8.8.8:53");
        assert_eq!(data["cached"], false);
        assert_eq!(data["answers"][0], "1.2.3.4");
        assert_eq!(data["answers"][1], "2001:db8::1");
        assert_eq!(data["rcode"], "NOERROR");
        assert_eq!(data["error"], "");
        assert_eq!(data["delay"], 12);
        assert_eq!(data["time"], "2026-11-28T12:00:00.000Z");
    }
}
