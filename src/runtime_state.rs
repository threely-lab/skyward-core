//! Global runtime state shared by the JNI bridge, the mobile `invokeMethod`
//! handlers and the TUN loop: the active engine and its config path.

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::common::TrafficStats;
use crate::config::Config;
use crate::tunnel::Engine;

/// The live engine, swapped atomically by setupConfig/updateConfig.
static ENGINE: RwLock<Option<Arc<Engine>>> = RwLock::const_new(None);
static CONFIG_PATH: RwLock<Option<PathBuf>> = RwLock::const_new(None);
static TRAFFIC: std::sync::OnceLock<Arc<TrafficStats>> = std::sync::OnceLock::new();

pub(crate) fn traffic() -> Arc<TrafficStats> {
    TRAFFIC
        .get_or_init(|| Arc::new(TrafficStats::default()))
        .clone()
}

/// Invalidates App probes when the engine, Geo data, or host network changes.
static CORE_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn core_epoch() -> u64 {
    CORE_EPOCH.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn bump_core_epoch() {
    CORE_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn try_engine() -> Option<Arc<Engine>> {
    ENGINE.try_read().ok()?.clone()
}

pub async fn engine() -> Option<Arc<Engine>> {
    ENGINE.read().await.clone()
}

pub(crate) async fn install_geo(engine: &Engine, home: &std::path::Path, resource: crate::geo::Resource, bytes: &[u8], generation: u64, url: &str) -> Result<(), String> {
    let active = ENGINE.read().await;
    if !active.as_ref().is_some_and(|active| std::ptr::eq(active.as_ref(), engine)) {
        return Err("config changed during Geo download; retry".into());
    }
    crate::geo::maintenance::install_current(engine, home, resource, bytes, generation, url)
}

/// Build an engine from a config and install it as the active one.
pub async fn apply_config(config: Config, config_path: PathBuf, data_dir: PathBuf) -> Arc<Engine> {
    crate::geo::maintenance::stop();
    let engine = Arc::new(Engine::new(config, traffic(), &data_dir).await);
    if let Some(previous) = ENGINE.write().await.replace(engine.clone()) {
        previous.providers.stop_refresh();
    }
    *CONFIG_PATH.write().await = Some(config_path);
    CORE_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    engine
}

/// Install an already-built engine (used on first startup / fallback).
pub async fn set_engine(engine: Arc<Engine>) {
    crate::geo::maintenance::stop();
    if let Some(previous) = ENGINE.write().await.replace(engine) {
        previous.providers.stop_refresh();
    }
}

/// Load config from `path`, parse it, and apply. Returns an error string on
/// failure (matching the Go `withMessage` convention).
///
/// `skip_routes` is Go's `params.Base != nil` early return: a base-merged
/// config is a ready config with no raw tree to inject scenario routes
/// into, so the routes are skipped there and the applied state is cleared.
pub async fn apply_config_from_path(path: &str, skip_routes: bool) -> Result<(), String> {
    let log = |m: &str| {
        tracing::info!("{}", m);
        crate::jni::emit_log_event(&format!("[rust-core] {}", m));
    };
    log(&format!("apply_config: loading {}", path));
    let config_path = PathBuf::from(path);
    // Read once and also scan the raw YAML, so a profile whose groups our
    // schema drops is visible in the log (parsed vs raw counts).
    let text = match std::fs::read_to_string(&config_path) {
        Ok(t) => t,
        Err(e) => {
            let msg = format!("apply_config: READ FAILED: {}", e);
            log(&msg);
            return Err(msg);
        }
    };
    if let Ok(serde_yaml::Value::Mapping(map)) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
        let seq_len = |key: &str| {
            map.get(serde_yaml::Value::String(key.to_string()))
                .and_then(|v| v.as_sequence())
                .map(|s| s.len())
                .unwrap_or(0)
        };
        log(&format!(
            "apply_config: raw yaml top-level keys={}, proxies={}, proxy-groups={}, rules={}",
            map.len(),
            seq_len("proxies"),
            seq_len("proxy-groups"),
            seq_len("rules")
        ));
        // Show one url-test group verbatim to reveal how its members are stored.
        if let Some(groups) = map
            .get(serde_yaml::Value::String("proxy-groups".into()))
            .and_then(|v| v.as_sequence())
        {
            for g in groups {
                let kind = g.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if kind.eq_ignore_ascii_case("url-test") {
                    let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                    let keys: Vec<String> = g
                        .as_mapping()
                        .map(|m| {
                            m.keys()
                                .filter_map(|k| k.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let proxies_len = g
                        .get("proxies")
                        .and_then(|v| v.as_sequence())
                        .map(|s| s.len())
                        .unwrap_or(0);
                    log(&format!(
                        "apply_config: url-test group {:?} keys={:?} proxies_len={} raw={:?}",
                        name, keys, proxies_len, g
                    ));
                    break;
                }
            }
        }
    }
    // Scenario routes go in ahead of the profile's own rules (Go's
    // loadSetupConfig → parseRouted, core/config.go:237-242). The
    // parse is retried with offending routes dropped; a config that
    // fails for its own reasons fails as it would without routes.
    let config = if skip_routes {
        crate::mobile::rcx::set_applied_routes(Default::default());
        match Config::from_str(&text) {
            Ok(c) => c,
            Err(e) => {
                log(&format!("apply_config: PARSE FAILED: {}", e));
                return Err(e.to_string());
            }
        }
    } else {
        let (routes, key) = crate::mobile::rcx::scenario_routes_for_config();
        if routes.is_empty() {
            crate::mobile::rcx::set_applied_routes(Default::default());
            match Config::from_str(&text) {
                Ok(c) => c,
                Err(e) => {
                    log(&format!("apply_config: PARSE FAILED: {}", e));
                    return Err(e.to_string());
                }
            }
        } else {
            match crate::mobile::rcx_routes::parse_routed(&text, &routes, &key, |t| {
                Config::from_str(t).map_err(|e| e.to_string())
            }) {
                Ok((cfg, applied)) => {
                    if !applied.problems.is_empty() {
                        log(&format!(
                            "apply_config: scenario routes applied with {} problem(s)",
                            applied.problems.len()
                        ));
                    }
                    crate::mobile::rcx::set_applied_routes(applied);
                    cfg
                }
                Err(e) => {
                    // The offered routes are marked applied so the
                    // engine does not retry a config that cannot be
                    // built (Go's loadSetupConfig error branch).
                    crate::mobile::rcx::set_applied_routes(
                        crate::mobile::rcx_scenario::AppliedRoutes {
                            applied: true,
                            key,
                            ..Default::default()
                        },
                    );
                    log(&format!("apply_config: PARSE FAILED: {}", e));
                    return Err(e);
                }
            }
        }
    };
    log(&format!(
        "apply_config: parsed {} proxies, {} groups, {} rules, {} providers",
        config.proxies.len(),
        config.proxy_groups.len(),
        config.rules.len(),
        config.proxy_providers.len()
    ));
    // A node whose transport or TLS settings we do not map still builds an
    // outbound, then fails the handshake with no hint why. Name what each kind
    // asked for (secrets redacted) so a subscription's shape is visible.
    {
        let mut kinds: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for p in &config.proxies {
            *kinds.entry(p.kind.clone()).or_insert(0) += 1;
        }
        log(&format!("apply_config: proxy kinds {:?}", kinds));
        for p in &config.proxies {
            let network = p.network.as_deref().unwrap_or("tcp");
            if network != "tcp" || p.security.is_some() || p.reality_opts.is_some() {
                log(&format!(
                    "apply_config: node {:?} kind={} server={:?}:{:?} network={} tls={:?} security={:?} flow={:?} sni={:?} reality={:?} ws={:?} grpc={:?}",
                    p.name,
                    p.kind,
                    p.server,
                    p.port,
                    network,
                    p.tls,
                    p.security,
                    p.flow,
                    p.sni.as_deref().or(p.servername.as_deref()).or(p.server_name.as_deref()),
                    p.reality_opts.as_ref().map(|r| (r.public_key.is_some(), r.short_id.is_some())),
                    p.ws_opts.as_ref().and_then(|w| w.path.clone()),
                    p.grpc_opts.as_ref().and_then(|g| g.service_name.clone()),
                ));
            }
        }
    }
    let data_dir = config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    // Do not download GeoX files while setupConfig is waiting for the engine.
    // At this point startTun has not installed Android's protect() callback,
    // so the download socket can be routed back into the VPN and stall startup.
    // Existing local files are loaded by Engine::new; maintenance starts once
    // the listener/TUN lifecycle has installed the socket protection callback.

    log("apply_config: building engine...");
    apply_config(config, config_path, data_dir).await;
    log("apply_config: engine built and installed");
    Ok(())
}

pub fn traffic_snapshot(total: bool) -> crate::common::TrafficSnapshot {
    if total {
        traffic().snapshot()
    } else {
        traffic().rate()
    }
}

pub async fn config_path() -> Option<PathBuf> {
    CONFIG_PATH.read().await.clone()
}

/// Read the active config file and decode it to a JSON value (RawConfig shape).
pub async fn raw_config_json() -> Result<serde_json::Value, String> {
    let path = config_path().await.ok_or("no config applied")?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let value: serde_json::Value = serde_yaml::from_str(&text).map_err(|e| e.to_string())?;
    Ok(value)
}

/// Read a specific config file path and decode to JSON.
pub fn raw_config_json_at(path: &str) -> Result<serde_json::Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_yaml::from_str(&text).map_err(|e| e.to_string())
}

/// Read raw config JSON from an optional path, falling back to the active one.
pub async fn read_raw_config(path: Option<&str>) -> Result<serde_json::Value, String> {
    if let Some(p) = path {
        if !p.is_empty() {
            return raw_config_json_at(p);
        }
    }
    raw_config_json().await
}

/// Test-only lock to serialize tests that mutate the global engine.
#[cfg(test)]
pub static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn applies_config_and_exposes_engine() {
        let _guard = TEST_LOCK.lock().unwrap();
        // Global state is shared across tests in one process; don't assume it
        // starts empty — just verify an applied engine is retrievable.
        let config = Config::from_str("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let e = apply_config(config, PathBuf::from("c.yaml"), PathBuf::from(".")).await;
        assert!(Arc::ptr_eq(&e, &engine().await.unwrap()));
    }
}
