//! Minimal DNS layer. The Go kernel has a full fake-ip / DoH / DoT resolver;
//! this slice provides a cached async forward resolver, which is enough for
//! IP-CIDR rule matching and for establishing direct connections.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::config::DnsConfig;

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
fn parse_upstream(server: &str) -> Option<std::net::SocketAddr> {
    if let Ok(addr) = server.parse::<std::net::SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Some(std::net::SocketAddr::new(ip, 53));
    }
    None
}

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
}

impl Resolver {
    const MAX_CACHE_ENTRIES: usize = 512;

    pub fn new(config: DnsConfig) -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
            ttl: Duration::from_secs(60),
            config: Arc::new(RwLock::new(config)),
        }
    }

    /// Drop every cached answer (clearDnsCache). The next lookup re-queries.
    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }

    /// Replace the nameserver list and flush the cache (updateDns). An
    /// empty list restores the defaults in `upstreams()`.
    pub fn set_nameservers(&self, servers: Vec<String>) {
        {
            let mut config = self.config.write().unwrap();
            config.nameserver = servers;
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

        let mut addrs = Vec::new();
        for qtype in [1u16, 28u16] {
            let qname = if qtype == 1 { "A" } else { "AAAA" };
            let mut outcome: Option<(String, Vec<IpAddr>, String, String)> = None;
            for server in self.upstreams() {
                let Some(addr) = parse_upstream(&server) else {
                    continue;
                };
                match crate::net::dns_query(addr, host, qtype).await {
                    Ok(answer) => {
                        outcome = Some((
                            server.clone(),
                            answer.addrs,
                            answer.rcode,
                            String::new(),
                        ));
                        break;
                    }
                    Err(e) => {
                        outcome = Some((server.clone(), Vec::new(), String::new(), e.to_string()));
                    }
                }
            }
            let (upstream, found, rcode, error) =
                outcome.unwrap_or_default();
            let delay = started.elapsed().as_millis() as i64;
            self.emit(host, qname, initiator, &upstream, false, &found, &rcode, &error, delay);
            addrs.extend(found);
        }
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no DNS answer for {}", host),
            ));
        }

        let mut cache = self.cache.lock().unwrap();
        let now = Instant::now();
        cache.retain(|_, entry| entry.expires > now);
        if cache.len() >= Self::MAX_CACHE_ENTRIES {
            if let Some(key) = cache.keys().next().cloned() {
                cache.remove(&key);
            }
        }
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

    /// DNS servers to query. Configured nameservers that are not plain
    /// `host[:port]` (for example DoH URLs) are ignored, and if none remain we
    /// fall back to public resolvers so a lookup can still succeed.
    fn upstreams(&self) -> Vec<String> {
        let valid: Vec<String> = self
            .config
            .read()
            .unwrap()
            .nameserver
            .iter()
            .filter(|s| parse_upstream(s).is_some())
            .cloned()
            .collect();
        if valid.is_empty() {
            vec!["223.5.5.5".to_string(), "8.8.8.8".to_string()]
        } else {
            valid
        }
    }

    fn cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        let mut cache = self.cache.lock().unwrap();
        let Some(entry) = cache.get(host) else {
            return None;
        };
        if entry.expires > Instant::now() {
            return Some(entry.addrs.clone());
        }
        cache.remove(host);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
