//! The tunnel glues inbound connections to rules and outbound adapters.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

/// Nodes that failed before any downstream bytes arrived for a destination.
/// A later connection to the same site skips them (per-site failover). Entries
/// expire so a recovered node gets retried.
static NODE_FAILURES: LazyLock<Mutex<HashMap<String, (Instant, Vec<String>)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
const FAILURE_TTL: Duration = Duration::from_secs(300);

pub(crate) fn failed_nodes_for(target: &str) -> Vec<String> {
    let mut map = NODE_FAILURES.lock().unwrap();
    map.retain(|_, (at, _)| at.elapsed() < FAILURE_TTL);
    map.get(target)
        .map(|(_, nodes)| nodes.clone())
        .unwrap_or_default()
}

pub(crate) fn note_failure(target: &str, node: &str) {
    if node == "DIRECT" || node == "REJECT" {
        return;
    }
    let mut map = NODE_FAILURES.lock().unwrap();
    let entry = map
        .entry(target.to_string())
        .or_insert((Instant::now(), Vec::new()));
    entry.0 = Instant::now();
    if !entry.1.iter().any(|n| n == node) {
        entry.1.push(node.to_string());
    }
}

pub mod connection;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;

use crate::adapter::provider::ProxyProviderRegistry;
use crate::adapter::{BoxedStream, OutboundManager};
use crate::common::{SharedTraffic, TargetAddr};
use crate::config::Config;
use crate::dns::Resolver;
use crate::geo::GeoData;
use crate::rules::provider::ProviderRegistry;
use crate::rules::RuleSet;

use connection::{ConnectionTracker, Network};

/// AsyncWrite wrapper that feeds bytes moved through it into the traffic counters.
struct CountingWriter<W> {
    inner: W,
    counter: Arc<AtomicU64>,
    traffic: SharedTraffic,
    upload: bool,
}

impl<W> CountingWriter<W> {
    fn new(inner: W, counter: Arc<AtomicU64>, traffic: SharedTraffic, upload: bool) -> Self {
        Self { inner, counter, traffic, upload }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CountingWriter<W> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.counter.fetch_add(n as u64, Ordering::Relaxed);
                if this.upload {
                    this.traffic.add_upload(n as u64);
                } else {
                    this.traffic.add_download(n as u64);
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub struct Engine {
    pub(crate) rule_bytes: usize,
    pub(crate) proxy_bytes: usize,
    pub config: Config,
    pub rules: RuleSet,
    pub resolver: Resolver,
    pub outbounds: OutboundManager,
    pub traffic: SharedTraffic,
    pub mode: RwLock<String>,
    pub geo: Arc<GeoData>,
    pub geo_settings: std::sync::RwLock<crate::geo::maintenance::Settings>,
    pub providers: Arc<ProviderRegistry>,
    pub proxy_providers: Arc<ProxyProviderRegistry>,
    pub connections: Arc<ConnectionTracker>,
    /// Fires when the App asks for the connection list to be closed, so the
    /// relays stop instead of leaving established flows on the old outbound.
    pub close_signal: Arc<tokio::sync::Notify>,
}

/// Rate-limited diagnostics for connection routing, so the log shows which
/// rule/outbound a connection used.
fn dial_diag(message: String) {
    static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 200 {
        crate::jni::emit_log_event(&format!("[rust-core] {}", message));
    }
}

impl Engine {
    pub async fn new(config: Config, traffic: SharedTraffic, data_dir: &Path) -> Self {
        let t0 = std::time::Instant::now();
        let log = |s: String| {
            tracing::info!("{}", s);
            crate::jni::emit_log_event(&format!("[rust-core] {}", s));
        };
        let rules = RuleSet::new(&config.rules);
        let resolver = Resolver::new(config.dns.clone().unwrap_or_default());
        // Diagnostics: show the mode and the final (MATCH) rule target. If all
        // traffic resolves to DIRECT, the mode or the fallback rule is the cause.
        let match_rule = rules
            .rules
            .iter()
            .rev()
            .find(|r| matches!(r.kind, crate::rules::RuleKind::Match));
        log(format!(
            "engine: mode={} rules={} match_target={:?}",
            config.mode,
            rules.rules.len(),
            match_rule.map(|r| r.target.as_str())
        ));
        log(format!("engine: rules/resolver done ({:?})", t0.elapsed()));
        let proxy_providers = Arc::new(ProxyProviderRegistry::load(&config, data_dir).await);
        log(format!("engine: proxy_providers done ({:?})", t0.elapsed()));
        let mut outbounds = OutboundManager::new(&config);
        log(format!("engine: outbounds done ({:?})", t0.elapsed()));

        // Provider nodes become first-class outbounds so groups and rules can
        // refer to them by name.
        let provider_nodes = proxy_providers.all_outbounds();
        for (name, outbound) in &provider_nodes {
            outbounds.register(name.clone(), outbound.clone());
        }
        for (name, dialer) in proxy_providers.all_dialer_proxies() {
            outbounds.register_dialer_proxy(name, dialer);
        }
        for g in &config.proxy_groups {
            if !g.use_providers.is_empty() {
                let mut members = g.proxies.clone();
                members.extend(proxy_providers.member_names(&g.use_providers));
                outbounds.set_group_members(&g.name, members);
            }
        }
        // Route groups (include-all) also gain the provider nodes, like
        // GLOBAL does — the config-time expansion only saw file proxies.
        let provider_names: Vec<String> = provider_nodes.iter().map(|(n, _)| n.clone()).collect();
        for g in outbounds.groups.values_mut() {
            if g.include_all {
                for n in &provider_names {
                    if !g.members.contains(n) {
                        g.members.push(n.clone());
                    }
                }
            }
        }
        if let Some(global) = outbounds.groups.get_mut("GLOBAL") {
            global.members.extend(provider_nodes.into_iter().map(|(name, _)| name));
        }

        let mode = RwLock::new(config.mode.clone());
        log(format!("engine: loading geo ({:?})", t0.elapsed()));
        // mihomo keeps GeoX files in the core home dir, which may differ from
        // the config file's parent. Search both so GEOIP/GEOSITE rules work.
        let home = crate::mobile::home_dir();
        let geo_dirs: Vec<&Path> = match home.as_deref() {
            Some(h) if h != data_dir => vec![data_dir, h],
            _ => vec![data_dir],
        };
        let geo = Arc::new(GeoData::load_from(&geo_dirs));
        let geo_settings = std::sync::RwLock::new(crate::geo::maintenance::Settings::from(&config));
        log(format!("engine: geo done ({:?}) geoip={} geosite={} ({:?})",
            t0.elapsed(), geo.geoip.len(), geo.geosite.len(), t0.elapsed()));
        let providers = ProviderRegistry::load(&config, data_dir).await;
        log(format!("engine: rule providers done ({:?})", t0.elapsed()));
        let connections = Arc::new(ConnectionTracker::new());
        let strings = |v: &Vec<String>| v.capacity() * std::mem::size_of::<String>()
            + v.iter().map(String::capacity).sum::<usize>();
        let rule_bytes = strings(&config.rules) + rules.rules.capacity() * std::mem::size_of::<crate::rules::Rule>()
            + rules.rules.iter().map(crate::rules::Rule::heap_bytes).sum::<usize>();
        let proxy_bytes = config.proxies.capacity() * std::mem::size_of::<crate::config::ProxyDef>()
            + config.proxy_groups.capacity() * std::mem::size_of::<crate::config::ProxyGroupDef>()
            + config.proxy_groups.iter().map(|g| strings(&g.proxies)).sum::<usize>()
            + outbounds.groups.values().map(|g| strings(&g.members)).sum::<usize>()
            + proxy_providers.proxy_bytes();
        Self {
            rule_bytes,
            proxy_bytes,
            config,
            rules,
            resolver,
            outbounds,
            traffic,
            mode,
            geo,
            geo_settings,
            providers,
            proxy_providers,
            connections,
            close_signal: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Close every tracked connection and stop the relays behind them.
    pub async fn close_connections(&self) -> usize {
        let count = self.connections.close_all().await;
        self.close_signal.notify_waiters();
        count
    }

    /// True when the resolved outbound refuses the connection (a REJECT
    /// sentinel or a reject-type proxy). Checked by name would miss a
    /// reject def with a custom name.
    fn is_reject(&self, name: &str) -> bool {
        self.outbounds
            .outbound(name)
            .is_some_and(|o| o.kind() == "Reject")
    }

    /// Choose a rule target based on the active mode and the rule set.
    pub async fn decide(&self, target: &TargetAddr) -> String {
        let mode = self.mode.read().await.clone();
        match mode.as_str() {
            "direct" => "DIRECT".to_string(),
            "global" => "GLOBAL".to_string(),
            _ => {
                // Resolve only when a rule actually needs the target IP. A
                // DOMAIN rule never does; mihomo resolves lazily too, so a
                // real DNS lookup is not paid on every connection.
                let mut resolved: Option<IpAddr> = None;
                let mut attempted = false;
                for rule in &self.rules.rules {
                    if (self.geo.geoip.is_empty() || self.geo.geosite.is_empty())
                        && (rule.missing_geo(&self.geo)
                            || (rule.kind == crate::rules::RuleKind::RuleSet
                                && self.providers.missing_geo(&rule.value, &self.geo))) {
                        return "REJECT".to_string();
                    }
                    // Match hostname and literal-IP entries first. A classical
                    // provider may contain both domain and IP entries; a domain
                    // hit should not wait for an unnecessary DNS query.
                    if rule.matches(target, None, Some(&self.geo), Some(&self.providers)) {
                        return rule.target.clone();
                    }
                    let needs_resolve = rule.needs_resolve(target)
                        && (rule.kind != crate::rules::RuleKind::RuleSet
                            || self.providers.needs_resolve(&rule.value, target));
                    if needs_resolve {
                        if !attempted {
                            attempted = true;
                            if let TargetAddr::Domain(h, _) = target {
                                resolved = self.resolver.resolve_first(h).await.ok();
                            }
                        }
                        if rule.matches(target, resolved, Some(&self.geo), Some(&self.providers)) {
                            return rule.target.clone();
                        }
                    }
                }
                // No rule matched (e.g. GEOIP/GEOSITE with empty geo data,
                // or RULE-SET with no provider). Say why instead of
                // silently routing to DIRECT.
                static NO_MATCH: std::sync::atomic::AtomicUsize =
                    std::sync::atomic::AtomicUsize::new(0);
                if NO_MATCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 10 {
                    crate::jni::emit_log_event(&format!(
                        "[rust-core] no rule matched for {} (geoip={} geosite={} rule-providers={}); using DIRECT",
                        target.address(), self.geo.geoip.len(), self.geo.geosite.len(), self.providers.len()
                    ));
                }
                "DIRECT".to_string()
            }
        }
    }

    /// Dial a target through the rule/outbound pipeline without relaying.
    /// Used by the TUN stack, which drives the socket itself and only needs a
    /// connected stream to bridge bytes into.
    pub async fn dial(&self, target: &TargetAddr) -> io::Result<BoxedStream> {
        let rule_target = self.decide(target).await;
        let (final_name, picks) = self
            .outbounds
            .resolve_detailed(&rule_target, Some(target), None, false, true)
            .await;
        dial_diag(format!(
            "dial {} -> rule={} outbound={}",
            target.address(),
            rule_target,
            final_name
        ));
        if self.is_reject(&final_name) {
            // The dial below fails at once and the flow never reaches the
            // tracker, so record the rejection synchronously or the App's
            // ad-block history never sees it.
            crate::mobile::traffic_history::record_reject(
                &target.host(),
                &rule_target,
                &rule_target,
                "tcp",
                "",
            );
        }
        match self.outbounds.connect_named(&final_name, target).await {
            Ok(stream) => {
                crate::mobile::rcx_strategy_rt::note_picks(
                    &self.outbounds,
                    &picks,
                    false,
                    false,
                    crate::mobile::rcx_strategy_rt::now_ms(),
                );
                Ok(stream)
            }
            Err(e) => {
                crate::mobile::rcx_strategy_rt::note_picks(
                    &self.outbounds,
                    &picks,
                    true,
                    false,
                    crate::mobile::rcx_strategy_rt::now_ms(),
                );
                dial_diag(format!(
                    "dial {} via {} FAILED: {}",
                    target.address(),
                    final_name,
                    e
                ));
                Err(e)
            }
        }
    }

    /// Open a UDP packet session to `target` through the rule/outbound
    /// pipeline. Used by the TUN stack's UDP session manager. Returns the
    /// session plus the rule and final outbound that served it, so the
    /// caller can register the session with the connection tracker the
    /// way TCP flows do.
    pub async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> io::Result<(Box<dyn crate::adapter::PacketConn>, String, String)> {
        let rule_target = self.decide(target).await;
        let key = target.address();
        // Same per-site failover as TCP: a node whose UDP failed for this
        // destination before is skipped, so a QUIC session does not keep
        // picking the same dead node (the X/GitHub UDP bug).
        let mut skipped: Vec<String> = crate::tunnel::failed_nodes_for(&key);
        let mut last_error = None;
        for _ in 0..8 {
            let (final_name, picks) = self
                .outbounds
                .resolve_skipping_detailed(&rule_target, &skipped, Some(target), None, true, true)
                .await;
            dial_diag(format!(
                "dial_udp {} -> rule={} outbound={}",
                target.address(),
                rule_target,
                final_name
            ));
            if self.is_reject(&final_name) {
                // A reject can never succeed: record it once and refuse
                // immediately instead of burning the failover loop on it.
                crate::mobile::traffic_history::record_reject(
                    &target.host(),
                    &rule_target,
                    &rule_target,
                    "udp",
                    "",
                );
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "rejected by rule",
                ));
            }
            match self.outbounds.connect_udp_named(&final_name, target).await {
                Ok(conn) => {
                    crate::mobile::rcx_strategy_rt::note_picks(
                        &self.outbounds,
                        &picks,
                        false,
                        true,
                        crate::mobile::rcx_strategy_rt::now_ms(),
                    );
                    return Ok((conn, rule_target, final_name));
                }
                Err(e) => {
                    dial_diag(format!(
                        "dial_udp {} via {} FAILED: {}",
                        target.address(),
                        final_name,
                        e
                    ));
                    crate::mobile::rcx_strategy_rt::note_picks(
                        &self.outbounds,
                        &picks,
                        true,
                        true,
                        crate::mobile::rcx_strategy_rt::now_ms(),
                    );
                    crate::tunnel::note_failure(&key, &final_name);
                    skipped.push(final_name.clone());
                    if skipped.len() >= self.outbounds.groups.len().max(2) {
                        break;
                    }
                    last_error = Some(e);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "no UDP outbound available")
        }))
    }

    /// Dial a target through a specific outbound/group name (used by delay tests).
    pub async fn dial_named(&self, name: &str, target: &TargetAddr) -> io::Result<BoxedStream> {
        let (final_name, picks) = self
            .outbounds
            .resolve_detailed(name, Some(target), None, false, true)
            .await;
        let res = self.outbounds.connect_named(&final_name, target).await;
        crate::mobile::rcx_strategy_rt::note_picks(
            &self.outbounds,
            &picks,
            res.is_err(),
            false,
            crate::mobile::rcx_strategy_rt::now_ms(),
        );
        res
    }

    /// Drive a single inbound connection to completion. `prefix` carries bytes
    /// already consumed from the inbound during handshakes (e.g. an HTTP head).
    pub async fn handle(&self, target: TargetAddr, inbound: TcpStream, prefix: &[u8]) -> io::Result<()> {
        Self::handle_inbound(self, target, inbound, prefix).await
    }

    pub(crate) async fn handle_inbound(
        engine: impl std::ops::Deref<Target = Self>,
        target: TargetAddr,
        inbound: TcpStream,
        prefix: &[u8],
    ) -> io::Result<()> {
        // The peer address is the only source IP the kernel ever sees:
        // sticky-session picks hash it, and the tracker records it.
        let peer = inbound.peer_addr().ok();
        let src_ip = peer.as_ref().map(|a| a.ip().to_string());
        let rule_target = engine.decide(&target).await;
        let (final_name, picks) = engine
            .outbounds
            .resolve_detailed(&rule_target, Some(&target), src_ip.as_deref(), false, true)
            .await;
        if engine.is_reject(&final_name) {
            // The dial below fails at once and this tracker entry dies
            // within milliseconds, far below the history sampler's 1 s
            // tick, so record the rejection synchronously or the App's
            // ad-block history never sees it.
            crate::mobile::traffic_history::record_reject(
                &target.host(),
                &rule_target,
                &rule_target,
                "tcp",
                "",
            );
        }

        tracing::info!(
            target = %target.address(),
            rule = %rule_target,
            outbound = %final_name,
            "establish"
        );

        let source = peer.map(|addr| (addr.ip().to_string(), addr.port()));
        let (connection, up_counter, down_counter) = engine.connections
            .add(&target, &rule_target, "", vec![final_name.clone(), rule_target.clone()], Network::Tcp, source, None)
            .await;

        let relay = async move {
                match engine.outbounds.connect_named(&final_name, &target).await {
                    Err(e) => {
                        crate::mobile::rcx_strategy_rt::note_picks(
                            &engine.outbounds,
                            &picks,
                            true,
                            false,
                            crate::mobile::rcx_strategy_rt::now_ms(),
                        );
                        dial_diag(format!(
                            "dial {} via {} FAILED: {}",
                            target.address(),
                            final_name,
                            e
                        ));
                        Err(e)
                    }
                    Ok(mut remote) => {
                        crate::mobile::rcx_strategy_rt::note_picks(
                            &engine.outbounds,
                            &picks,
                            false,
                            false,
                            crate::mobile::rcx_strategy_rt::now_ms(),
                        );
                        let traffic = engine.traffic.clone();
                        drop(engine);
                        if !prefix.is_empty() {
                            remote.write_all(prefix).await?;
                        }
                        let (mut rin, mut win) = tokio::io::split(inbound);
                        let (mut rout, mut wout) = tokio::io::split(remote);
                        let mut up = CountingWriter::new(&mut wout, up_counter, traffic.clone(), true);
                        let mut down = CountingWriter::new(&mut win, down_counter, traffic, false);
                        let result = tokio::select! {
                            r = tokio::io::copy(&mut rin, &mut up) => r.map(|_| ()),
                            r = tokio::io::copy(&mut rout, &mut down) => r.map(|_| ()),
                        };
                        let _ = wout.shutdown().await;
                        let _ = win.shutdown().await;
                        result
                    }
                }
        };
        tokio::select! {
            biased;
            _ = connection.closed() => Ok(()),
            result = relay => result,
        }
    }
}
