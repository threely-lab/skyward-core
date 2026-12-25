//! Deserialization of the mihomo-compatible YAML configuration.

use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Plain HTTP proxy port (`port` in mihomo).
    pub port: Option<u16>,
    /// SOCKS5 proxy port.
    #[serde(rename = "socks-port")]
    pub socks_port: Option<u16>,
    /// Combined HTTP + SOCKS5 port.
    #[serde(rename = "mixed-port")]
    pub mixed_port: Option<u16>,
    #[serde(rename = "redir-port")]
    pub redir_port: Option<u16>,
    #[serde(rename = "tproxy-port")]
    pub tproxy_port: Option<u16>,
    #[serde(rename = "allow-lan")]
    pub allow_lan: bool,
    pub mode: String,
    #[serde(rename = "log-level")]
    pub log_level: String,
    #[serde(rename = "external-controller")]
    pub external_controller: Option<String>,
    #[serde(rename = "external-ui")]
    pub external_ui: Option<String>,
    pub secret: String,
    pub proxies: Vec<ProxyDef>,
    #[serde(rename = "proxy-groups")]
    pub proxy_groups: Vec<ProxyGroupDef>,
    #[serde(rename = "rule-providers")]
    pub rule_providers: HashMap<String, RuleProviderDef>,
    #[serde(rename = "proxy-providers")]
    pub proxy_providers: HashMap<String, ProxyProviderDef>,
    pub rules: Vec<String>,
    pub dns: Option<DnsConfig>,
    /// TUN inbound. Android passes the device in from VpnService; on Linux the
    /// kernel creates the interface and the policy routes itself.
    pub tun: Option<TunSection>,
    /// User-defined proxy chains, materialised into cloned nodes + hidden
    /// groups by [Config::materialize_chains] at load time.
    #[serde(default)]
    pub chains: Vec<ChainSpec>,
    /// Filled by materialize_chains; not deserialized from YAML.
    #[serde(skip)]
    pub chain_reports: Vec<ChainReport>,
}

/// mihomo's `tun:` block, narrowed to what the Linux inbound implements.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TunSection {
    pub enable: bool,
    #[serde(rename = "interface-name")]
    pub interface_name: Option<String>,
    pub stack: Option<String>,
    pub mtu: Option<usize>,
    /// CIDRs routed into the device. Empty means `0.0.0.0/0`.
    #[serde(rename = "route-address")]
    pub route_address: Vec<String>,
    /// Destinations kept on the machine's own table (LAN, management nets).
    #[serde(rename = "route-exclude-address")]
    pub route_exclude_address: Vec<String>,
    /// Interfaces whose traffic is captured. `lo` means host-generated only;
    /// an empty list captures every interface.
    #[serde(rename = "include-interface")]
    pub include_interface: Vec<String>,
    #[serde(rename = "dns-hijack")]
    pub dns_hijack: Vec<String>,
}

/// One user-defined chain: 2-3 hops, entry first, exit last. The core clones
/// each hop into a virtual node wired with `dialer-proxy` to the previous hop,
/// so selecting the chain's exit node makes traffic traverse the whole chain.
#[derive(Debug, Clone, Deserialize)]
pub struct ChainSpec {
    pub name: String,
    pub hops: Vec<String>,
    #[serde(rename = "target-group")]
    pub target_group: Option<String>,
    #[serde(default = "default_true")]
    pub offered: bool,
    #[serde(default)]
    pub heal: bool,
}

fn default_true() -> bool { true }

/// The core's report for one chain after materialisation, mirrored to the App
/// so the chain page can show ok/degraded/broken status.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ChainReport {
    pub name: String,
    pub status: String,
    pub hops: Vec<String>,
    #[serde(rename = "targetGroup")]
    pub target_group: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: None,
            socks_port: None,
            mixed_port: None,
            redir_port: None,
            tproxy_port: None,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
            external_controller: None,
            external_ui: None,
            secret: String::new(),
            proxies: Vec::new(),
            proxy_groups: Vec::new(),
            rule_providers: HashMap::new(),
            proxy_providers: HashMap::new(),
            rules: Vec::new(),
            dns: None,
            tun: None,
            chains: Vec::new(),
            chain_reports: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProxyDef {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub cipher: Option<String>,
    pub password: Option<String>,
    pub psk: Option<String>,
    pub version: Option<i32>,
    pub protocol: Option<String>,
    pub obfs: Option<String>,
    #[serde(rename = "obfs-password")]
    pub obfs_password: Option<String>,
    /// Hysteria2 bandwidth hints, e.g. `100 Mbps`.
    pub up: Option<String>,
    pub down: Option<String>,
    /// TUIC UDP relay mode: `native` (QUIC datagrams, default) or
    /// `quic` (packet streams).
    #[serde(rename = "udp-relay-mode")]
    pub udp_relay_mode: Option<String>,
    /// WireGuard keys and interface addresses (classic single-peer
    /// form; the `peers` list form is honoured too).
    #[serde(rename = "private-key")]
    pub private_key: Option<String>,
    #[serde(rename = "public-key")]
    pub public_key: Option<String>,
    #[serde(rename = "preshared-key")]
    pub preshared_key: Option<String>,
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    pub peers: Option<Vec<WireguardPeer>>,
    pub username: Option<String>,
    pub uuid: Option<String>,
    pub sni: Option<String>,
    pub tls: Option<bool>,
    #[serde(rename = "server-name")]
    pub server_name: Option<String>,
    /// mihomo spells the TLS server name `servername` (no dash).
    pub servername: Option<String>,
    #[serde(rename = "skip-cert-verify")]
    pub skip_cert_verify: Option<bool>,
    /// Transport: `tcp` (default), `ws`, `grpc`, `h2`, `quic`, `http`.
    pub network: Option<String>,
    /// VLESS/VMess flow, e.g. `xtls-rprx-vision`.
    pub flow: Option<String>,
    /// VLESS security: `none`, `tls`, `reality`.
    pub security: Option<String>,
    #[serde(rename = "client-fingerprint")]
    pub client_fingerprint: Option<String>,
    pub fingerprint: Option<String>,
    #[serde(rename = "reality-opts")]
    pub reality_opts: Option<RealityOpts>,
    #[serde(rename = "ws-opts")]
    pub ws_opts: Option<WsOpts>,
    #[serde(rename = "grpc-opts")]
    pub grpc_opts: Option<GrpcOpts>,
    #[serde(rename = "xhttp-opts")]
    pub xhttp_opts: Option<XHttpOpts>,
    #[serde(rename = "http-opts")]
    pub http_opts: Option<HttpOpts>,
    /// Chain this node through another proxy. The core builds a dial chain
    /// at dial time: this node's TCP connection to its own server is opened
    /// through the named proxy, mirroring mihomo's `dialer-proxy`.
    #[serde(rename = "dialer-proxy")]
    pub dialer_proxy: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HttpOpts {
    /// mihomo allows path as a string or a list of candidate paths
    /// (one is picked per connection); a list appears in real
    /// subscriptions and must not fail the whole config parse.
    #[serde(default, deserialize_with = "de_host_list")]
    pub path: Option<String>,
    /// mihomo spells host as a list; a single string also appears.
    #[serde(default, deserialize_with = "de_host_list")]
    pub host: Option<String>,
}

fn de_host_list<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_yaml::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_yaml::Value::String(s)) => Some(s),
        Some(serde_yaml::Value::Sequence(seq)) => seq
            .first()
            .and_then(|v| v.as_str().map(str::to_string)),
        _ => None,
    })
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct XHttpOpts {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    /// auto | packet-up | stream-up | stream-one
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WireguardPeer {
    pub server: Option<String>,
    pub port: Option<u16>,
    #[serde(rename = "public-key")]
    pub public_key: Option<String>,
    #[serde(rename = "preshared-key")]
    pub preshared_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RealityOpts {
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub short_id: Option<String>,
    #[serde(default)]
    pub spider_x: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WsOpts {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(rename = "max-early-data", default)]
    pub max_early_data: Option<u64>,
    #[serde(rename = "early-data-header-name", default)]
    pub early_data_header_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct GrpcOpts {
    #[serde(rename = "grpc-service-name", default)]
    pub service_name: Option<String>,
}

impl ProxyDef {
    /// The TLS server name the node asks for. mihomo spells it `servername`;
    /// `sni` and `server-name` appear in older/other configs.
    pub fn tls_server_name(&self) -> Option<&str> {
        self.sni
            .as_deref()
            .or(self.servername.as_deref())
            .or(self.server_name.as_deref())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyGroupDef {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    /// Optional group icon (URL or name), passed through to the App's group
    /// view. Absent in most profiles; chain-generated groups never have one.
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub proxies: Vec<String>,
    /// `include-all: true` — the group holds every proxy in the
    /// config (mihomo). Scenario route groups are built this way;
    /// without the expansion they would be empty select groups.
    #[serde(rename = "include-all", default)]
    pub include_all: bool,
    /// Provider names whose proxies should be included as members (`use:`).
    #[serde(rename = "use", default)]
    pub use_providers: Vec<String>,
    pub url: Option<String>,
    pub interval: Option<u64>,
    /// The App hides groups whose `hidden` is true (e.g. the script's
    /// "Auto/Fallback/LoadBalance" and per-region auto-test groups). Without
    /// propagating it, getProxies marks every group visible and the proxy
    /// list grows a wall of internal groups.
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RuleProviderDef {
    #[serde(rename = "type")]
    pub kind: String,
    pub behavior: String,
    pub path: Option<String>,
    pub url: Option<String>,
    pub format: Option<String>,
    pub interval: Option<u64>,
    #[serde(default)]
    pub payload: Vec<String>,
}

impl Default for RuleProviderDef {
    fn default() -> Self {
        Self {
            kind: String::new(),
            behavior: "classical".to_string(),
            path: None,
            url: None,
            format: None,
            interval: None,
            payload: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HealthCheckConfig {
    pub enable: bool,
    pub url: Option<String>,
    pub interval: Option<u64>,
    #[serde(rename = "expected-status")]
    pub expected_status: Option<String>,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enable: false,
            url: Some("http://www.gstatic.com/generate_204".to_string()),
            interval: Some(300),
            expected_status: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ProxyProviderDef {
    #[serde(rename = "type")]
    pub kind: String,
    pub path: Option<String>,
    pub url: Option<String>,
    pub interval: Option<u64>,
    pub filter: Option<String>,
    #[serde(rename = "exclude-filter")]
    pub exclude_filter: Option<String>,
    #[serde(rename = "exclude-type")]
    pub exclude_type: Option<String>,
    #[serde(rename = "health-check")]
    pub health_check: HealthCheckConfig,
    pub payload: Vec<ProxyDef>,
}

impl Default for ProxyProviderDef {
    fn default() -> Self {
        Self {
            kind: String::new(),
            path: None,
            url: None,
            interval: None,
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: HealthCheckConfig::default(),
            payload: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub enable: bool,
    #[serde(rename = "enhanced-mode")]
    pub enhanced_mode: String,
    pub nameserver: Vec<String>,
    pub fallback: Vec<String>,
    #[serde(rename = "fake-ip-range")]
    pub fake_ip_range: Option<String>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: true,
            enhanced_mode: "redir-host".to_string(),
            nameserver: Vec::new(),
            fallback: Vec::new(),
            fake_ip_range: None,
        }
    }
}

impl Config {
    pub fn from_str(s: &str) -> anyhow::Result<Self> {
        let mut cfg: Config = serde_yaml::from_str(s)?;
        cfg.validate()?;
        cfg.materialize_chains();
        Ok(cfg)
    }

    /// Expand each chain into cloned virtual nodes plus a hidden select group.
    ///
    /// For a chain `A -> B -> C`:
    ///   - clone B as `"chain ⟶ B"` with `dialer-proxy: A`
    ///   - clone C as `"chain ⟶ C"` with `dialer-proxy: chain ⟶ B`
    ///   - create hidden select group `chain` whose members are the clones
    ///   - inject `chain` into the target group (default: first real group)
    ///
    /// The chain node is therefore selectable in the server list; selecting it
    /// makes the core dial A to reach B's server, then B to reach C's server.
    pub fn materialize_chains(&mut self) {
        if self.chains.is_empty() {
            return;
        }
        // Snapshot the source definitions so clones never chain off each other.
        let sources: HashMap<String, ProxyDef> = self.proxies.iter()
            .map(|p| (p.name.clone(), p.clone()))
            .collect();
        let default_target = self.proxy_groups.iter()
            .find(|g| !g.name.eq_ignore_ascii_case("GLOBAL") && !g.proxies.is_empty())
            .map(|g| g.name.clone());
        let mut reports = Vec::new();

        for spec in &self.chains {
            let hops: Vec<String> = spec.hops.iter()
                .filter(|h| !h.is_empty())
                .cloned()
                .collect();
            if hops.len() < 2 {
                reports.push(ChainReport {
                    name: spec.name.clone(), status: "broken".into(),
                    hops: hops.clone(), target_group: spec.target_group.clone(),
                });
                continue;
            }
            // Resolve each hop to a concrete source proxy. A hop may name a
            // group: pick its first member, mirroring the simple group resolve
            // used elsewhere in this slice.
            let concrete: Vec<Option<ProxyDef>> = hops.iter().map(|hop| {
                if let Some(p) = sources.get(hop) {
                    return Some(p.clone());
                }
                // group -> first concrete member that exists in sources
                self.proxy_groups.iter()
                    .find(|g| &g.name == hop)
                    .and_then(|g| g.proxies.iter().find_map(|m| sources.get(m).cloned()))
            }).collect();
            if concrete.iter().any(|c| c.is_none()) {
                reports.push(ChainReport {
                    name: spec.name.clone(), status: "broken".into(),
                    hops: hops.clone(), target_group: spec.target_group.clone(),
                });
                continue;
            }

            let mut dialer: Option<String> = None;
            let mut members = Vec::new();
            for (i, hop) in hops.iter().enumerate() {
                let src = concrete[i].as_ref().unwrap();
                let mut clone = src.clone();
                clone.name = format!("{} ⟶ {}", spec.name, hop);
                // Only hops after the entry are told to dial through the
                // previous hop. Overwriting the entry's own dialer-proxy would
                // silently drop a source node's preconfigured front proxy.
                if i > 0 {
                    clone.dialer_proxy = dialer.clone();
                }
                // Only the last hop reaches the site. Intermediate clones stay
                // in `proxies` for the next hop's dialer-proxy to reference,
                // but they must NOT be offered as standalone group members: a
                // select group defaults to its first member, so including the
                // entry hop made the chain dial just one hop.
                if i + 1 == hops.len() {
                    members.push(clone.name.clone());
                }
                self.proxies.push(clone);
                dialer = Some(format!("{} ⟶ {}", spec.name, hop));
            }

            let chain_group_name = spec.name.clone();
            self.proxy_groups.push(ProxyGroupDef {
                name: chain_group_name.clone(),
                kind: "select".into(),
                // Chain-generated groups have no icon; the App falls back to
                // its default group glyph for them.
                icon: None,
                proxies: members,
                include_all: false,
                use_providers: Vec::new(),
                url: None,
                interval: None,
                hidden: true, // chain materialization group is internal-only
            });
            let target = spec.target_group.clone()
                .or_else(|| default_target.clone());
            if let Some(target) = &target {
                if let Some(group) = self.proxy_groups.iter_mut()
                    .find(|g| &g.name == target && g.name != chain_group_name)
                {
                    group.proxies.push(chain_group_name.clone());
                }
            }
            reports.push(ChainReport {
                name: spec.name.clone(), status: "ok".into(),
                hops, target_group: target,
            });
        }
        self.apply_chain_reports(reports);
    }

    fn apply_chain_reports(&mut self, reports: Vec<ChainReport>) {
        // Stored transiently on the config; surfaced to the App through the
        // chain-report method below. Kept as a field so no global state leaks.
        self.chain_reports = reports;
    }

    /// Reports for the chains loaded from config.
    pub fn chain_reports(&self) -> &[ChainReport] {
        &self.chain_reports
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("read config {}: {}", path.display(), e))?;
        Self::from_str(&text)
    }

    fn validate(&self) -> anyhow::Result<()> {
        const MODES: [&str; 3] = ["rule", "direct", "global"];
        if !MODES.contains(&self.mode.as_str()) {
            anyhow::bail!("invalid mode '{}' (expected rule/direct/global)", self.mode);
        }
        // mihomo keys proxies and groups by name and lets a later entry replace
        // an earlier one, so a repeat is a warning here rather than a load
        // failure. Real subscriptions rely on it: naming a group GLOBAL (a
        // built-in group) or reusing a proxy's name parses fine there, and
        // rejecting it left the core with no config at all.
        let mut seen: Vec<&str> = vec!["DIRECT", "REJECT", "GLOBAL"];
        for (i, name) in self.proxies.iter().map(|p| p.name.as_str()).enumerate() {
            if name.is_empty() {
                anyhow::bail!("proxy name at index {} is empty", i);
            }
            if seen.contains(&name) {
                tracing::warn!("duplicate proxy name '{}' (the last one wins, as mihomo does)", name);
            } else {
                seen.push(name);
            }
        }
        for (i, name) in self.proxy_groups.iter().map(|g| g.name.as_str()).enumerate() {
            if name.is_empty() {
                anyhow::bail!("proxy group name at index {} is empty", i);
            }
            if seen.contains(&name) {
                tracing::warn!(
                    "proxy group '{}' shares its name with a proxy or a built-in group (mihomo allows this)",
                    name
                );
            } else {
                seen.push(name);
            }
        }
        Ok(())
    }

    /// Apply command-line overrides on top of the file configuration.
    pub fn apply_overrides(&mut self, o: &Overrides) {
        if let Some(p) = o.socks_port { self.socks_port = Some(p); }
        if let Some(p) = o.http_port { self.port = Some(p); }
        if let Some(p) = o.mixed_port { self.mixed_port = Some(p); }
        if let Some(c) = &o.external_controller { self.external_controller = Some(c.clone()); }
    }
}

#[derive(Default, Debug)]
pub struct Overrides {
    pub socks_port: Option<u16>,
    pub http_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub external_controller: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_opts_path_accepts_string_or_list() {
        // Real-world subscriptions spell http-opts.path as a YAML
        // list; that must parse (first entry wins), not fail the
        // whole config (device log 2026-11-20: proxies[245]).
        let yaml = r#"
proxies:
  - name: h2node
    type: vless
    server: example.com
    port: 443
    network: h2
    http-opts:
      path:
        - /first
        - /second
      host:
        - example.com
"#;
        let c = Config::from_str(yaml).unwrap();
        let opts = c.proxies[0].http_opts.as_ref().unwrap();
        assert_eq!(opts.path.as_deref(), Some("/first"));
        assert_eq!(opts.host.as_deref(), Some("example.com"));
    }

    #[test]
    fn parses_mihomo_kebab_case_keys() {
        let yaml = r#"
socks-port: 7891
mixed-port: 7892
allow-lan: true
log-level: debug
external-controller: 127.0.0.1:9090
proxy-groups:
  - name: auto
    type: url-test
    proxies: [DIRECT]
dns:
  enhanced-mode: fake-ip
rules:
  - MATCH,DIRECT
"#;
        let c = Config::from_str(yaml).unwrap();
        assert_eq!(c.socks_port, Some(7891));
        assert_eq!(c.mixed_port, Some(7892));
        assert!(c.allow_lan);
        assert_eq!(c.log_level, "debug");
        assert_eq!(c.external_controller.as_deref(), Some("127.0.0.1:9090"));
        assert_eq!(c.proxy_groups.len(), 1);
        assert_eq!(c.dns.unwrap().enhanced_mode, "fake-ip");
    }

    #[test]
    fn parses_tun_section() {
        let yaml = r#"
tun:
  enable: true
  interface-name: skyward
  mtu: 9000
  include-interface: [lo]
  route-exclude-address: [192.168.0.0/16]
"#;
        let tun = Config::from_str(yaml).unwrap().tun.unwrap();
        assert!(tun.enable);
        assert_eq!(tun.interface_name.as_deref(), Some("skyward"));
        assert_eq!(tun.mtu, Some(9000));
        assert_eq!(tun.include_interface, vec!["lo"]);
        assert_eq!(tun.route_exclude_address, vec!["192.168.0.0/16"]);
        assert!(Config::from_str("mode: rule").unwrap().tun.is_none());
    }

    #[test]
    fn duplicate_names_load_like_mihomo() {
        // A group named GLOBAL is a built-in group's name; mihomo accepts it.
        let yaml = r#"
proxy-groups:
  - {name: GLOBAL, type: select, proxies: [DIRECT]}
"#;
        assert!(Config::from_str(yaml).is_ok());
        // A repeated proxy name is last-wins, not a load failure.
        let yaml = r#"
proxies:
  - {name: dup, type: ss, server: a, port: 1}
  - {name: dup, type: ss, server: b, port: 2}
"#;
        let c = Config::from_str(yaml).unwrap();
        assert_eq!(c.proxies.len(), 2);
    }

    #[test]
    fn rejects_unknown_mode() {
        assert!(Config::from_str("mode: bogus").is_err());
    }

    #[test]
    fn materializes_chain_into_clones_and_group() {
        let yaml = r#"
mode: rule
rules:
  - MATCH,DIRECT
proxies:
  - {name: RU, type: ss, server: ru.example, port: 8388, cipher: aes-128-gcm, password: p}
  - {name: NL, type: ss, server: nl.example, port: 8388, cipher: aes-128-gcm, password: p}
proxy-groups:
  - {name: Proxy, type: select, proxies: [RU, NL]}
chains:
  - name: ViaRU
    hops: [RU, NL]
    target-group: Proxy
"#;
        let cfg = Config::from_str(yaml).unwrap();
        // 2 source nodes + 2 clones (RU-clone, NL-clone).
        assert_eq!(cfg.proxies.len(), 4);
        let ru_clone = cfg.proxies.iter().find(|p| p.name == "ViaRU ⟶ RU").unwrap();
        let nl_clone = cfg.proxies.iter().find(|p| p.name == "ViaRU ⟶ NL").unwrap();
        assert_eq!(ru_clone.dialer_proxy, None);          // entry: direct
        assert_eq!(nl_clone.dialer_proxy.as_deref(), Some("ViaRU ⟶ RU")); // exit via entry
        // Hidden select group with ONLY the exit clone as a member: the
        // entry/intermediate clones stay in `proxies` for dialer-proxy links
        // but must not be selectable, or the chain dials just one hop.
        let group = cfg.proxy_groups.iter().find(|g| g.name == "ViaRU").unwrap();
        assert_eq!(group.kind, "select");
        assert_eq!(group.proxies, vec!["ViaRU ⟶ NL"]);
        // Chain name injected into the target group.
        let target = cfg.proxy_groups.iter().find(|g| g.name == "Proxy").unwrap();
        assert!(target.proxies.contains(&"ViaRU".to_string()));
        assert_eq!(cfg.chain_reports().len(), 1);
        assert_eq!(cfg.chain_reports()[0].status, "ok");
    }

    #[test]
    fn materializes_three_hop_chain() {
        let yaml = r#"
mode: rule
rules:
  - MATCH,DIRECT
proxies:
  - {name: A, type: ss, server: a, port: 1, cipher: aes-128-gcm, password: p}
  - {name: B, type: ss, server: b, port: 2, cipher: aes-128-gcm, password: p}
  - {name: C, type: ss, server: c, port: 3, cipher: aes-128-gcm, password: p}
proxy-groups:
  - {name: Proxy, type: select, proxies: [A, B, C]}
chains:
  - {name: chain, hops: [A, B, C], target-group: Proxy}
"#;
        let cfg = Config::from_str(yaml).unwrap();
        let b = cfg.proxies.iter().find(|p| p.name == "chain ⟶ B").unwrap();
        let c = cfg.proxies.iter().find(|p| p.name == "chain ⟶ C").unwrap();
        assert_eq!(b.dialer_proxy.as_deref(), Some("chain ⟶ A"));
        assert_eq!(c.dialer_proxy.as_deref(), Some("chain ⟶ B"));
    }
}
