//! Rule providers (`rule-providers` + `RULE-SET` rules). Supports file, inline
//! and http(s) vehicles, with yaml / text / mrs payloads and the three Go
//! behaviors. Remote providers are fetched (and cached to their `path`) at
//! config load, concurrently, like mihomo.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use ipnet::IpNet;
use crate::fetch::fetch_url_timeout;
use crate::common::TargetAddr;
use crate::common::domains::Domains;
use crate::config::{Config, RuleProviderDef};
use crate::geo::GeoData;
use crate::rules::mrs::parse_mrs;
use crate::rules::Rule;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    Domain,
    IpCidr,
    Classical,
}

impl Behavior {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpCidr => "ipcidr",
            Self::Classical => "classical",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "domain" => Some(Self::Domain),
            "ipcidr" => Some(Self::IpCidr),
            "classical" | "" => Some(Self::Classical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainMode {
    /// "example.com" — the host itself only.
    Exact,
    /// "+.example.com" — the host and all its subdomains.
    Suffix,
    /// ".example.com" / "*.example.com" — subdomains only.
    SubOnly,
}

#[derive(Debug, Clone)]
pub enum Entry {
    Domain { value: String, mode: DomainMode },
    Cidr(IpNet),
    IpRange(IpAddr, IpAddr),
    Classical(Box<Rule>),
}

/// Parse one domain-behavior line into an entry, with mihomo's prefix
/// semantics. Lines carrying a `/` or a leftover `*` segment are not
/// plain domains and are dropped, as the Go domain strategy drops them.
pub(crate) fn domain_entry(line: &str) -> Option<Entry> {
    let line = line.trim().to_ascii_lowercase();
    if line.is_empty() || line.contains('/') {
        return None;
    }
    let (value, mode) = if let Some(rest) = line.strip_prefix("+.") {
        (rest, DomainMode::Suffix)
    } else if let Some(rest) = line.strip_prefix('.') {
        (rest, DomainMode::SubOnly)
    } else if let Some(rest) = line.strip_prefix("*.") {
        (rest, DomainMode::SubOnly)
    } else {
        (line.as_str(), DomainMode::Exact)
    };
    if value.is_empty() || value.contains('*') {
        return None;
    }
    Some(Entry::Domain { value: value.to_string(), mode })
}

fn ip_in_range(ip: IpAddr, from: IpAddr, to: IpAddr) -> bool {
    match (ip, from, to) {
        (IpAddr::V4(a), IpAddr::V4(f), IpAddr::V4(t)) => {
            let (a, f, t) = (u32::from(a), u32::from(f), u32::from(t));
            f <= a && a <= t
        }
        (IpAddr::V6(a), IpAddr::V6(f), IpAddr::V6(t)) => {
            let (a, f, t) = (u128::from(a), u128::from(f), u128::from(t));
            f <= a && a <= t
        }
        _ => false,
    }
}

#[derive(Debug)]
pub struct RuleProvider {
    pub name: String,
    behavior: Behavior,
    entries: Box<[Entry]>,
    exact: Domains,
    suffix: Domains,
    sub_only: Domains,
    count: usize,
    heap_bytes: usize,
}

impl RuleProvider {
    pub fn new(name: String, behavior: Behavior, lines: Vec<String>) -> Self {
        let mut entries = Vec::new();
        for line in lines {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let entry = match behavior {
                Behavior::Domain => match domain_entry(line) {
                    Some(entry) => entry,
                    None => continue,
                },
                Behavior::IpCidr => match IpNet::from_str(line.trim_start_matches("IP-CIDR,")) {
                    Ok(net) => Entry::Cidr(net),
                    Err(_) => continue,
                },
                Behavior::Classical => {
                    // Provider entries have no adapter; add a synthetic one so
                    // the ordinary rule parser can be reused.
                    match Rule::parse(&format!("{},__provider__", line)) {
                        Some(mut rule) => {
                            rule.raw = String::new();
                            rule.target = String::new();
                            Entry::Classical(Box::new(rule))
                        }
                        None => continue,
                    }
                }
            };
            entries.push(entry);
        }
        Self::from_entries(name, behavior, entries)
    }

    pub fn from_entries(name: String, behavior: Behavior, entries: Vec<Entry>) -> Self {
        let count = entries.len();
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        let mut sub_only = Vec::new();
        let mut heap_bytes = name.capacity();
        let entries: Box<[_]> = entries.into_iter().filter_map(|entry| {
            match entry {
                Entry::Domain { value, mode } => {
                    match mode {
                        DomainMode::Exact => exact.push(value),
                        DomainMode::Suffix => suffix.push(value),
                        DomainMode::SubOnly => sub_only.push(value),
                    }
                    return None;
                }
                Entry::Classical(ref rule) => heap_bytes += std::mem::size_of::<Rule>() + rule.heap_bytes(),
                _ => {}
            }
            Some(entry)
        }).collect();
        let exact = Domains::new(exact);
        let suffix = Domains::new(suffix);
        let sub_only = Domains::new(sub_only);
        heap_bytes += std::mem::size_of_val(&*entries) + exact.heap_bytes() + suffix.heap_bytes() + sub_only.heap_bytes();
        Self { name, behavior, entries, exact, suffix, sub_only, count, heap_bytes }
    }

    pub fn matches(&self, addr: &TargetAddr, resolved: Option<IpAddr>, geo: &GeoData) -> bool {
        if self.count != self.entries.len() {
            if let TargetAddr::Domain(host, _) = addr {
                let host = host.to_ascii_lowercase();
                if self.exact.contains(&host) || self.suffix.contains(&host)
                    || self.suffix.matches_subdomain(&host) || self.sub_only.matches_subdomain(&host) {
                    return true;
                }
            }
        }
        let ip = resolved.or_else(|| match addr {
            TargetAddr::Ip(ip, _) => Some(*ip),
            _ => None,
        });
        self.entries.iter().any(|entry| match entry {
            Entry::Domain { .. } => unreachable!(),
            Entry::Cidr(net) => ip.map(|ip| net.contains(&ip)).unwrap_or(false),
            Entry::IpRange(from, to) => ip.map(|ip| ip_in_range(ip, *from, *to)).unwrap_or(false),
            Entry::Classical(rule) => {
                let entry_ip = if rule.no_resolve && matches!(addr, TargetAddr::Domain(..)) {
                    None
                } else {
                    ip
                };
                rule.matches(addr, entry_ip, Some(geo), None)
            },
        })
    }

    /// Whether any entry can use a DNS result for this domain. Domain-only
    /// providers (including MRS domain sets) must not trigger DNS lookups.
    pub fn needs_resolve(&self, addr: &TargetAddr) -> bool {
        if !matches!(addr, TargetAddr::Domain(..)) {
            return false;
        }
        self.entries.iter().any(|entry| match entry {
            Entry::Cidr(_) | Entry::IpRange(_, _) => true,
            Entry::Classical(rule) => rule.needs_resolve(addr),
            Entry::Domain { .. } => false,
        })
    }

    pub fn len(&self) -> usize {
        self.count
    }
}

#[derive(Debug, Default)]
pub struct ProviderRegistry {
    /// Interior mutability lets the periodic refresh task swap entries while
    /// rule matching (sync, shared reference) keeps reading them.
    providers: RwLock<HashMap<String, RuleProvider>>,
    refresh_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for ProviderRegistry {
    fn drop(&mut self) {
        self.stop_refresh();
    }
}

impl ProviderRegistry {
    pub(crate) fn heap_bytes(&self) -> usize {
        self.providers.read().unwrap().values().map(|p| p.heap_bytes).sum()
    }

    pub fn stop_refresh(&self) {
        for task in self.refresh_tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }

    pub fn len(&self) -> usize {
        self.providers.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.read().unwrap().is_empty()
    }

    /// Build all providers. Network/file failures are logged and skipped so
    /// the kernel still starts with the remaining rules.
    pub async fn load(config: &Config, data_dir: &Path) -> Arc<Self> {
        let mut registry = Self::default();
        let mut refresh_defs: Vec<(String, RuleProviderDef)> = Vec::new();
        // Providers build concurrently: a profile can carry dozens of
        // remote sets and first load would otherwise serialize their
        // downloads. Failures stay per-provider so one bad set cannot
        // block the rest of the rules.
        let mut tasks = Vec::new();
        for (name, def) in &config.rule_providers {
            let name = name.clone();
            let def = def.clone();
            let data_dir = data_dir.to_path_buf();
            tasks.push(tokio::spawn(async move {
                let provider = Self::build(&name, &def, &data_dir, false).await;
                (name, def, provider)
            }));
        }
        for task in tasks {
            match task.await {
                Ok((name, def, Ok(provider))) => {
                    tracing::info!("rule provider {} loaded ({} entries)", name, provider.len());
                    registry
                        .providers
                        .write()
                        .unwrap()
                        .insert(name.clone(), provider);
                    // mihomo semantics: providers with an `interval` must
                    // refresh periodically. Start tasks after the registry is
                    // wrapped in an Arc below so they can share it.
                    if def.interval.filter(|s| *s > 0).is_some() {
                        refresh_defs.push((name, def));
                    }
                }
                Ok((name, _, Err(e))) => {
                    tracing::warn!("failed to load rule provider {}: {}", name, e)
                }
                Err(e) => tracing::warn!("rule provider task failed: {}", e),
            }
        }
        let registry = Arc::new(registry);
        for (name, def) in refresh_defs {
            let refresh_registry = Arc::downgrade(&registry);
            let refresh_dir = data_dir.to_path_buf();
            let seconds = def.interval.unwrap_or(3600).max(1);
            let task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(seconds));
                ticker.tick().await; // the first tick is immediate; skip it
                loop {
                    ticker.tick().await;
                    match Self::build(&name, &def, &refresh_dir, true).await {
                        Ok(provider) => {
                            let Some(registry) = refresh_registry.upgrade() else { break };
                            registry.providers.write().unwrap().insert(name.clone(), provider);
                            tracing::info!("rule provider {} refreshed", name);
                        }
                        Err(e) => tracing::warn!(
                            "rule provider {} refresh failed, keeping old rules: {}",
                            name, e
                        ),
                    }
                }
            });
            registry.refresh_tasks.lock().unwrap().push(task);
        }
        registry
    }

    async fn build(
        name: &str,
        def: &RuleProviderDef,
        data_dir: &Path,
        force: bool,
    ) -> io::Result<RuleProvider> {
        let behavior = Behavior::parse(&def.behavior).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("unknown provider behavior '{}'", def.behavior))
        })?;
        let format = def.format.as_deref().unwrap_or("yaml").to_ascii_lowercase();
        let parse = |raw: &[u8]| -> io::Result<RuleProvider> {
            if format == "mrs" {
                let entries = parse_mrs(raw, behavior)?;
                return Ok(RuleProvider::from_entries(name.to_string(), behavior, entries));
            }
            let lines = if raw.is_empty() {
                def.payload.clone()
            } else {
                parse_payload(raw, &format)
            };
            // parse_payload cannot fail syntactically: a truncated or corrupt
            // cache would otherwise become an empty ruleset and stick forever.
            if !raw.is_empty() && lines.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "provider payload contains no rules",
                ));
            }
            Ok(RuleProvider::new(name.to_string(), behavior, lines))
        };

        let raw: Vec<u8> = match def.kind.as_str() {
            "inline" => Vec::new(),
            "file" => {
                let path = def.path.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file provider needs path"))?;
                let path = resolve_path(path, data_dir);
                tokio::fs::read(&path).await.map_err(|e| io::Error::new(e.kind(), format!("read {}: {}", path.display(), e)))?
            }
            "http" => {
                // Prefer the cached copy so startup is instant and offline-safe,
                // but only when a refresh is not forced. A corrupt/truncated
                // cache must trigger a re-download instead of bricking the set.
                let cached = if force {
                    None
                } else {
                    match &def.path {
                        Some(path) => tokio::fs::read(resolve_path(path, data_dir)).await.ok(),
                        None => None,
                    }
                };
                if let Some(bytes) = cached {
                    if let Ok(provider) = parse(&bytes) {
                        return Ok(provider);
                    }
                    tracing::warn!("rule provider {} cache is corrupt, refetching", name);
                }
                let url = def.url.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "http provider needs url"))?;
                let bytes = fetch_url_timeout(url, Duration::from_secs(15), crate::fetch::MAX_BODY).await?;
                if let Some(path) = &def.path {
                    let path = resolve_path(path, data_dir);
                    if let Some(parent) = path.parent() {
                        let _ = tokio::fs::create_dir_all(parent).await;
                    }
                    let _ = tokio::fs::write(&path, &bytes).await;
                }
                bytes
            }
            other => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown provider type '{}'", other))),
        };
        parse(&raw)
    }

    pub fn insert(&mut self, provider: RuleProvider) {
        self.providers.write().unwrap().insert(provider.name.clone(), provider);
    }

    pub fn matches(&self, name: &str, addr: &TargetAddr, resolved: Option<IpAddr>, geo: &GeoData) -> bool {
        self.providers.read().unwrap().get(name)
            .map(|p| p.matches(addr, resolved, geo))
            .unwrap_or(false)
    }

    pub fn needs_resolve(&self, name: &str, addr: &TargetAddr) -> bool {
        self.providers.read().unwrap().get(name).map(|p| p.needs_resolve(addr)).unwrap_or(false)
    }

    pub fn missing_geo(&self, name: &str, geo: &GeoData) -> bool {
        self.providers.read().unwrap().get(name).is_some_and(|provider| {
            provider.entries.iter().any(|entry| {
                matches!(entry, Entry::Classical(rule) if rule.missing_geo(geo))
            })
        })
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.providers.read().unwrap().keys().cloned().collect();
        names.sort();
        names
    }

    pub fn snapshot(&self) -> Vec<ProviderInfo> {
        let guard = self.providers.read().unwrap();
        let mut items: Vec<ProviderInfo> = guard.values().map(|p| ProviderInfo {
            name: p.name.clone(),
            behavior: p.behavior.as_str().to_string(),
            count: p.len(),
        }).collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }
}

#[derive(serde::Serialize)]
pub struct ProviderInfo {
    pub name: String,
    pub behavior: String,
    pub count: usize,
}

fn resolve_path(path: &str, data_dir: &Path) -> std::path::PathBuf {
    let p = Path::new(path);
    if p.is_absolute() { p.to_path_buf() } else { data_dir.join(p) }
}

/// Extract payload lines from a yaml (`payload:` / `rules:`) or text document.
fn parse_payload(raw: &[u8], format: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    if format == "text" {
        return text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
            .map(str::to_string)
            .collect();
    }
    let mut lines = Vec::new();
    let mut in_payload = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_payload = trimmed.starts_with("payload:") || trimmed.starts_with("rules:");
            continue;
        }
        if in_payload {
            if let Some(value) = trimmed.strip_prefix("- ") {
                lines.push(value.trim().trim_matches('"').trim_matches('\'').to_string());
            }
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn periodic_refresh_runs_until_the_registry_is_stopped() {
        let dir = std::env::temp_dir().join(format!("skyward-refresh-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.txt");
        std::fs::write(&path, "before.example\n").unwrap();
        let config = Config::from_str("rule-providers:\n  test:\n    type: file\n    behavior: domain\n    format: text\n    path: rules.txt\n    interval: 1\n").unwrap();
        let registry = ProviderRegistry::load(&config, &dir).await;
        let geo = GeoData::default();
        let before = TargetAddr::Domain("before.example".into(), 443);
        let after = TargetAddr::Domain("after.example".into(), 443);
        assert!(registry.matches("test", &before, None, &geo));
        std::fs::write(&path, "after.example\n").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !registry.matches("test", &after, None, &geo) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }).await.unwrap();
        assert!(!registry.matches("test", &before, None, &geo));
        registry.stop_refresh();
        tokio::task::yield_now().await;
        std::fs::write(&path, "before.example\n").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        assert!(registry.matches("test", &after, None, &geo));
        assert!(!registry.matches("test", &before, None, &geo));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn refresh_tasks_do_not_keep_a_replaced_registry_alive() {
        let dir = std::env::temp_dir().join(format!("skyward-provider-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rules.txt"), "example.com\n").unwrap();
        let config = Config::from_str("rule-providers:\n  test:\n    type: file\n    behavior: domain\n    format: text\n    path: rules.txt\n    interval: 1\n").unwrap();
        let registry = ProviderRegistry::load(&config, &dir).await;
        assert_eq!(registry.refresh_tasks.lock().unwrap().len(), 1);
        let weak = Arc::downgrade(&registry);
        drop(registry);
        assert!(weak.upgrade().is_none());
        tokio::task::yield_now().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stopping_refresh_cancels_tasks_while_rules_remain_available() {
        let registry = Arc::new(ProviderRegistry::default());
        let task = tokio::spawn(std::future::pending::<()>());
        let abort = task.abort_handle();
        registry.refresh_tasks.lock().unwrap().push(task);
        registry.stop_refresh();
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
        assert!(registry.refresh_tasks.lock().unwrap().is_empty());
    }

    #[test]
    fn parses_yaml_payload() {
        let raw = b"payload:\n  - DOMAIN-SUFFIX,example.com\n  - 'DOMAIN-KEYWORD,ads'\nrules:\n  - 1.2.3.0/24\n";
        let lines = parse_payload(raw, "yaml");
        assert_eq!(lines, vec!["DOMAIN-SUFFIX,example.com", "DOMAIN-KEYWORD,ads", "1.2.3.0/24"]);
    }

    #[test]
    fn parses_text_payload() {
        let raw = b"# comment\nexample.com\n// premium comment\n.ads.example.com\n\n";
        let lines = parse_payload(raw, "text");
        assert_eq!(lines, vec!["example.com", ".ads.example.com"]);
    }

    #[test]
    fn domain_behavior_matches_mihomo_modes() {
        // mihomo domain semantics: a bare domain is exact-only, "+."
        // covers the host and its subdomains, "." is subdomains only.
        let provider = RuleProvider::new(
            "p".into(),
            Behavior::Domain,
            vec!["example.com".into(), "+.suffix.org".into(), ".ads.net".into()],
        );
        let geo = GeoData::default();
        let hits = |host: &str| provider.matches(&TargetAddr::Domain(host.into(), 80), None, &geo);
        assert!(hits("example.com"));
        assert!(!hits("www.example.com"));
        assert!(!hits("notexample.com"));
        assert!(hits("suffix.org"));
        assert!(hits("www.suffix.org"));
        assert!(!hits("notsuffix.org"));
        assert!(hits("cdn.ads.net"));
        assert!(!hits("ads.net"));
    }

    #[test]
    fn ipcidr_behavior_matches_ip() {
        let provider = RuleProvider::new("p".into(), Behavior::IpCidr, vec!["IP-CIDR,10.0.0.0/8".into()]);
        let geo = GeoData::default();
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(provider.matches(&TargetAddr::Ip(ip, 80), Some(ip), &geo));
        let other: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(!provider.matches(&TargetAddr::Ip(other, 80), Some(other), &geo));
    }

    #[test]
    fn classical_no_resolve_does_not_use_a_previously_resolved_domain() {
        let provider = RuleProvider::new(
            "p".into(), Behavior::Classical,
            vec!["IP-CIDR,10.0.0.0/8,no-resolve".into()],
        );
        let geo = GeoData::default();
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        let domain = TargetAddr::Domain("example.com".into(), 443);
        assert!(!provider.needs_resolve(&domain));
        assert!(!provider.matches(&domain, Some(ip), &geo));
        assert!(provider.matches(&TargetAddr::Ip(ip, 443), None, &geo));
    }

    #[test]
    fn classical_behavior_uses_rules() {
        let provider = RuleProvider::new("p".into(), Behavior::Classical, vec!["DOMAIN-KEYWORD,ads".into()]);
        let geo = GeoData::default();
        assert!(provider.matches(&TargetAddr::Domain("ads.example".into(), 80), None, &geo));
        assert!(!provider.matches(&TargetAddr::Domain("example.com".into(), 80), None, &geo));
    }
}
