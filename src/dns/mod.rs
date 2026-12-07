//! Cached DNS resolution with explicit UDP/TCP and authenticated DoH/DoT upstreams.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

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
pub fn set_shared_nameservers(servers: Vec<String>) {
    SHARED
        .get_or_init(|| Resolver::new(DnsConfig::default()))
        .set_nameservers(servers);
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
            ttl: Duration::from_secs(60),
            config: Arc::new(RwLock::new(config)),
            system_servers: Arc::new(RwLock::new(SHARED.get()
                .map(|resolver| resolver.system_servers.read().unwrap().clone())
                .unwrap_or_default())),
        }
    }

    /// Drop every cached answer (clearDnsCache). The next lookup re-queries.
    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }

    /// Update the device's `system` upstream without replacing profile DNS.
    pub fn set_nameservers(&self, servers: Vec<String>) {
        {
            *self.system_servers.write().unwrap() = servers;
        }
        self.clear_cache();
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

        let servers = self.upstreams();
        let mut failure = "no usable DNS upstreams (system DNS has not been supplied)".to_string();
        let mut addrs = Vec::new();
        for qtype in [1u16, 28u16] {
            let qname = if qtype == 1 { "A" } else { "AAAA" };
            let mut outcome: Option<(String, Vec<IpAddr>, String, String)> = None;
            for server in &servers {
                match upstream::query(server, host, qtype).await {
                    Ok(answer) => {
                        if answer.addrs.is_empty() {
                            failure = format!("{} returned no {} records", answer.rcode, qname);
                        }
                        outcome = Some((
                            server.clone(),
                            answer.addrs,
                            answer.rcode,
                            String::new(),
                        ));
                        break;
                    }
                    Err(e) => {
                        failure = e.to_string();
                        outcome = Some((server.clone(), Vec::new(), String::new(), failure.clone()));
                    }
                }
            }
            let (upstream, found, rcode, error) = outcome.unwrap_or_else(|| {
                (String::new(), Vec::new(), String::new(), failure.clone())
            });
            let delay = started.elapsed().as_millis() as i64;
            self.emit(host, qname, initiator, &upstream, false, &found, &rcode, &error, delay);
            addrs.extend(found);
        }
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no DNS answer for {}: {}", host, failure),
            ));
        }

        let mut cache = self.cache.lock().unwrap();
        cache.insert(
            host.to_string(),
            Entry {
                expires: Instant::now() + self.ttl,
                addrs: addrs.clone(),
            },
        );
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
            if server == "system" {
                self.system_servers.read().unwrap().clone()
            } else {
                vec![server.clone()]
            }
        }).collect()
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
        let mut config = DnsConfig::default();
        config.nameserver = vec!["system".into()];
        let resolver = Resolver::new(config);
        resolver.set_nameservers(vec!["192.0.2.1".into()]);
        assert_eq!(resolver.upstreams(), vec!["192.0.2.1"]);
        resolver.set_nameservers(Vec::new());
        assert!(resolver.upstreams().is_empty());
    }

    #[tokio::test]
    async fn failed_resolution_reports_the_upstream_cause() {
        for (server, cause) in [
            ("system", "system DNS has not been supplied"),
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
