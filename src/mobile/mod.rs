//! gomobile-compatible `invokeMethod` protocol.
//!
//! The Skyward Flutter App talks to its core by calling `invokeMethod(data)`
//! with a JSON `MethodCall` and receiving a JSON `MethodResponse` via a
//! callback. This module reproduces that wire contract in Rust so the core can
//! be bound to the App's `com.follow.clash.core.mobile.Mobile` JNI interface.
//!
//! Scope of this first slice: protocol framing + stateless/lifecycle methods.
//! Methods needing full runtime state return a structured `not_implemented`
//! error (same shape as the Go core) until they are ported.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use crate::common::VERSION;

pub mod chain_inspect;
pub mod country_table;
pub mod log_bridge;
mod outbound_ip;
pub mod profile_base;
pub mod rcx;
pub mod rcx_cond;
pub mod rcx_decide;
pub mod rcx_identity;
pub mod rcx_evidence;
pub mod rcx_policy;
pub mod rcx_machine;
pub mod rcx_probe;
pub mod rcx_profile;
pub mod rcx_routes;
pub mod rcx_scenario;
pub mod rcx_strategy_rt;
pub mod rule_sets;
pub mod service_check;
pub mod share_links;
pub mod strategy;
pub mod traffic_history;

use chain_inspect::handle_inspect_chain;
use rule_sets::{handle_compile_rule_set, handle_dump_rule_set};

#[derive(Debug, Clone, Deserialize)]
pub struct MethodCall {
    #[serde(default)]
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct MethodError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MethodResponse {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub result: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<MethodError>,
}

static IS_INIT: AtomicBool = AtomicBool::new(false);
static SEQ: AtomicU64 = AtomicU64::new(0);
static HOME_DIR: OnceLock<String> = OnceLock::new();

/// The core home dir (set by initClash), where mihomo keeps geoip.dat /
/// geosite.dat. Used by the engine to locate GeoX data.
pub fn home_dir() -> Option<PathBuf> {
    HOME_DIR.get().filter(|s| !s.is_empty()).map(PathBuf::from)
}

fn ok(id: &str, result: Value) -> Vec<u8> {
    encode(MethodResponse {
        id: id.to_string(),
        result,
        error: None,
    })
}

fn err(id: &str, code: &str, message: impl Into<String>) -> Vec<u8> {
    encode(MethodResponse {
        id: id.to_string(),
        result: Value::Null,
        error: Some(MethodError {
            code: code.to_string(),
            message: message.into(),
            details: None,
        }),
    })
}

fn encode(response: MethodResponse) -> Vec<u8> {
    serde_json::to_vec(&response).unwrap_or_else(|_| b"{}".to_vec())
}

/// Dispatch one call and return the encoded response bytes. A panic anywhere
/// in a handler is caught here: this runs under JNI, and a panic crossing an
/// `extern "system"` boundary is undefined behaviour (often an App crash).
pub fn invoke(data: &[u8]) -> Vec<u8> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(data))) {
        Ok(bytes) => bytes,
        Err(payload) => {
            let msg = panic_message(&payload);
            tracing::error!("core dispatch panicked: {}", msg);
            crate::jni::emit_log_event(&format!("[rust-core] dispatch panic: {}", msg));
            err("", "internal_error", format!("core panic: {}", msg))
        }
    }
}

fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

fn dispatch(data: &[u8]) -> Vec<u8> {
    let call: MethodCall = match serde_json::from_slice(data) {
        Ok(c) => c,
        Err(e) => return err("", "invalid_arguments", format!("decode method call: {}", e)),
    };
    SEQ.fetch_add(1, Ordering::Relaxed);

    match call.method.as_str() {
        "coreVersion" => ok(&call.id, Value::String(core_version())),
        "getIsInit" => ok(&call.id, Value::Bool(IS_INIT.load(Ordering::Relaxed))),
        "initClash" => handle_init_clash(&call),
        // A developer-only fatal-path test, mirroring Go's dispatch: the
        // process must die, so abort() — a panic! here would be swallowed
        // by the JNI catch_unwind guard and the test would silently pass.
        // No reply is sent, exactly like Go's `go handleCrash(); return`.
        "crash" => std::process::abort(),
        "forceGc" => handle_force_gc(&call),
        "shutdown" => {
            IS_INIT.store(false, Ordering::Relaxed);
            shutdown_runtime();
            ok(&call.id, Value::Bool(true))
        }
        "startListener" => handle_start_listener(&call),
        "stopListener" => handle_stop_listener(&call),
        "getProxies" => handle_get_proxies(&call),
        "changeProxy" => handle_change_proxy(&call),
        "asyncTestDelay" => handle_test_delay(&call),
        "probe" => handle_probe(&call),
        "serviceCheck" => service_check::handle_service_check(&call),
        "outboundIp" => outbound_ip::handle(&call),
        "getMemoryStats" => handle_memory_stats(&call),
        "validateProxies" => handle_validate_proxies(&call),
        "validateFilters" => handle_validate_filters(&call),
        "buildProfile" => handle_build_profile(&call),
        "startLog" => handle_start_log(&call),
        "stopLog" => handle_stop_log(&call),
        "watchRoute" => handle_watch_route(&call),
        "clearEffect" => handle_clear_effect(&call),
        "updateExternalProvider" => handle_update_external_provider(&call),
        "sideLoadExternalProvider" => handle_update_external_provider(&call),
        "getTraffic" => handle_get_traffic(&call, false),
        "getTotalTraffic" => handle_get_traffic(&call, true),
        "resetTraffic" => handle_reset_traffic(&call),
        "encodeShareLinks" => handle_encode_share_links(&call),
        "decodeShareLinks" => handle_decode_share_links(&call),
        "convertProxies" => handle_convert_proxies(&call),
        "getConfig" => handle_get_config(&call),
        "getProfileBase" => handle_get_profile_base(&call),
        "getProfileOutbounds" => handle_get_profile_outbounds(&call),
        "getProxyDefinition" => handle_get_proxy_definition(&call),
        "getExternalProviders" => handle_external_providers(&call),
        "getExternalProvider" => handle_external_provider(&call),
        "updateDns" => handle_update_dns(&call),
        "updateGeoData" => handle_update_geo_data(&call),
        "getTrafficHistory" => {
            traffic_history::ensure_sampler();
            let since = call.arguments.as_u64().unwrap_or(0);
            ok(&call.id, traffic_history::read(since))
        }
        "getConnections" => handle_get_connections(&call),
        "getConnectionCount" => handle_connection_count(&call),
        "closeConnections" => handle_close_connections(&call),
        "resetConnections" => handle_close_connections(&call),
        "closeConnection" => handle_close_connection(&call),
        "clearDnsCache" => handle_clear_dns_cache(&call),
        "getChainReports" => handle_get_chain_reports(&call),
        "rcxStatus" => ok(&call.id, block_on(rcx::status()).unwrap_or_else(|_| rcx::status_sync())),
        "rcxSetPolicy" => {
            let args = call.arguments.clone();
            ok(&call.id, block_on(rcx::set_policy(args)).unwrap_or_else(|_| rcx::status_sync()))
        }
        "rcxHints" => ok(&call.id, rcx::hints(&call.arguments)),
        // Unknown group/action surfaces as a method error (Go's
        // `rcx_error` wrapping); the App swallows it to a null
        // explanation / a status refresh. Never answer a fake hold.
        "rcxExplain" => match rcx::explain(call.arguments.as_str().unwrap_or("")) {
            Ok(v) => ok(&call.id, v),
            Err(e) => err(&call.id, "rcx_error", e),
        },
        "rcxJournal" => ok(&call.id, rcx::journal(&call.arguments)),
        "rcxAction" => {
            let args = call.arguments.clone();
            match block_on(rcx::action(args)) {
                Ok(Ok(v)) => ok(&call.id, v),
                Ok(Err(e)) => err(&call.id, "rcx_error", e),
                Err(e) => err(&call.id, "rcx_error", e),
            }
        }
        "rcxProfiles" => ok(&call.id, rcx::profiles()),
        "rcxStudio" => {
            let args = call.arguments.clone();
            ok(&call.id, block_on(rcx::studio(args)).unwrap_or_else(|_| json!({})))
        }
        "validateConfig" => handle_validate_config(&call),
        "decryptConfig" => handle_decrypt_config(&call),
        "dumpRuleSet" => handle_dump_rule_set(&call),
        "compileRuleSet" => handle_compile_rule_set(&call),
        "getChainReport" => handle_get_chain_reports(&call),
        "inspectChain" => handle_inspect_chain(&call),
        "setupConfig" => handle_setup_config(&call),
        #[cfg(windows)]
        "updateConfig" => handle_desktop_update_config(&call),
        #[cfg(not(windows))]
        "updateConfig" => handle_setup_config(&call),
        "quickSetup" => handle_quick_setup(&call),
        "message" => ok(&call.id, Value::Null),
        other => err(&call.id, "not_implemented", format!("unknown method: {}", other)),
    }
}

fn core_version() -> String {
    // A branded name so the diagnostics page shows this is the Skyward Rust
    // core, not the upstream Go core. The `clash.meta/` prefix needed for
    // subscription format detection is added by the App's uaFor(), so it is
    // deliberately not part of this string.
    format!("Skyward Core (Rust) v{}", VERSION)
}

fn handle_init_clash(call: &MethodCall) -> Vec<u8> {
    #[derive(Deserialize, Default)]
    struct InitParams {
        #[serde(rename = "home-dir", default)]
        home_dir: String,
    }
    let params: InitParams = serde_json::from_value(call.arguments.clone()).unwrap_or_default();
    let _ = HOME_DIR.set(params.home_dir);
    IS_INIT.store(true, Ordering::Relaxed);
    ok(&call.id, Value::Bool(true))
}

pub(crate) fn android_quick_setup(init: &str, setup: &str) -> String {
    let Ok(init) = serde_json::from_str::<Value>(init) else {
        return "invalid core initialization parameters".into();
    };
    let Some(home) = init.get("home-dir").and_then(Value::as_str).filter(|p| !p.is_empty()) else {
        return "core home directory is missing".into();
    };
    let Ok(mut arguments) = serde_json::from_str::<Value>(setup) else {
        return "invalid saved setup parameters".into();
    };
    let Some(params) = arguments.as_object_mut() else {
        return "invalid saved setup parameters".into();
    };
    let has_path = params.get("base").and_then(|base| base.get("path")).and_then(Value::as_str)
        .is_some_and(|p| !p.is_empty()) || params.get("path").and_then(Value::as_str)
        .is_some_and(|p| !p.is_empty());
    if !has_path {
        params.insert("path".into(), json!(PathBuf::from(home).join("config.yaml")));
    }

    let _ = HOME_DIR.set(home.to_owned());
    IS_INIT.store(true, Ordering::Relaxed);
    let result = handle_setup_config(&MethodCall {
        id: String::new(), method: "setupConfig".into(), arguments,
    });
    serde_json::from_slice::<Value>(&result).ok()
        .and_then(|value| value.get("result").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "invalid core setup response".into())
}

fn handle_get_proxies(call: &MethodCall) -> Vec<u8> {
    let future = async {
        let engine = crate::runtime_state::engine().await;
        let Some(engine) = engine else {
            return json!({"proxies": {}, "all": []});
        };
        let snapshots = engine.outbounds.snapshot();
        let mut views = serde_json::Map::new();
        for item in &snapshots {
            let mut view = serde_json::Map::new();
            view.insert("name".into(), Value::String(item.name.clone()));
            // App's GroupType enum matches on PascalCase names (Selector,
            // URLTest, ...) via `type.name == proxy.type`. Nodes already use
            // PascalCase kinds; map group kinds from config values as well.
            let display_type = match item.kind.as_str() {
                "select" | "GLOBAL" => "Selector",
                "url-test" => "URLTest",
                "fallback" => "Fallback",
                "load-balance" => "LoadBalance",
                "relay" => "Relay",
                other => other,
            };
            view.insert("type".into(), Value::String(display_type.to_string()));
            // Group icon from the profile (`icon:`), when the profile sets
            // one. Nodes and chain-generated groups carry none.
            if let Some(icon) = &item.icon {
                view.insert("icon".into(), Value::String(icon.clone()));
            }
            if !item.members.is_empty() {
                view.insert("all".into(), json!(item.members));
                if let Some(sel) = &item.selected {
                    view.insert("now".into(), Value::String(sel.clone()));
                }
                // The App filters groups with `hidden == false`. Propagate the
                // real flag from the profile so script auto-test groups
                // (hidden: true) stay out of the proxy list, like the Go
                // kernel does.
                view.insert("hidden".into(), Value::Bool(item.hidden));
            }
            views.insert(item.name.clone(), Value::Object(view));
        }
        // `all` is the group list in config order (GLOBAL first), matching the
        // Go kernel; nodes are reached through their group's `all`.
        let mut all: Vec<String> = engine.config.proxy_groups.iter()
            .map(|g| g.name.clone())
            .collect();
        if !all.iter().any(|n| n == "GLOBAL") {
            all.insert(0, "GLOBAL".to_string());
        }
        let result = json!({"proxies": views, "all": all});
        // Diagnostics: report group member counts so an empty strategy group is
        // visible in the log.
        let groups_info: Vec<String> = result["proxies"].as_object()
            .map(|m| m.iter()
                .filter_map(|(k, v)| {
                    v.get("all").map(|members| format!(
                        "{}({})={}",
                        k,
                        members.as_array().map(|a| a.len()).unwrap_or(0),
                        v["type"].as_str().unwrap_or("?")
                    ))
                })
                .collect())
            .unwrap_or_default();
        crate::jni::emit_log_event(&format!(
            "[rust-core] getProxies returning {} entries, all=[{}], {} groups: {}",
            result["proxies"].as_object().map(|m| m.len()).unwrap_or(0),
            result["all"].as_array().map(|a| a.iter()
                .filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
            groups_info.len(),
            groups_info.iter().take(10).cloned().collect::<Vec<_>>().join(", ")
        ));
        result
    };
    ok(&call.id, block_on(future).unwrap_or_else(|_| json!({"proxies": {}, "all": []})))
}

fn handle_change_proxy(call: &MethodCall) -> Vec<u8> {
    #[derive(Deserialize, Default)]
    struct Params {
        #[serde(rename = "group-name")]
        group_name: String,
        #[serde(rename = "proxy-name")]
        proxy_name: String,
    }
    let params: Params = serde_json::from_value(call.arguments.clone()).unwrap_or_default();
    let future = async move {
        let Some(engine) = crate::runtime_state::engine().await else {
            return json!({"message": "not initialized", "changed": false});
        };
        let before = engine.outbounds.groups.get(&params.group_name).and_then(|g| g.selected());
        let ok_change = engine.outbounds.set_selection(&params.group_name, &params.proxy_name);
        let after = engine.outbounds.groups.get(&params.group_name).and_then(|g| g.selected());
        if !ok_change {
            return json!({"message": "group not found", "changed": false});
        }
        json!({"message": "", "changed": before != after})
    };
    ok(&call.id, block_on(future).unwrap_or_else(|_| json!({"message": "error", "changed": false})))
}

/// Minimal HTTP GET through a named outbound; returns (status, body, delay_ms).
async fn http_probe(
    name: &str,
    url: &str,
    timeout_ms: i64,
) -> Option<(u16, String, i64)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rest = url.strip_prefix("http://")?;
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?;
    let port: u16 = authority.split(':').nth(1).and_then(|p| p.parse().ok()).unwrap_or(80);
    let target = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => crate::common::TargetAddr::Ip(ip, port),
        Err(_) => crate::common::TargetAddr::Domain(host.to_string(), port),
    };
    let path = format!("/{}", rest.split_once('/').map(|(_, p)| p).unwrap_or(""));
    let engine = crate::runtime_state::engine().await?;
    let dial_future = async {
        if name.is_empty() {
            engine.dial(&target).await
        } else {
            engine.dial_named(name, &target).await
        }
    };
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_millis(timeout_ms.max(1) as u64),
        dial_future,
    )
    .await.ok()?.ok()?;
    let start = std::time::Instant::now();
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", path, authority);
    tokio::time::timeout(
        std::time::Duration::from_millis(timeout_ms.max(1) as u64),
        stream.write_all(request.as_bytes()),
    ).await.ok()?.ok()?;
    let mut body = Vec::new();
    loop {
        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms.max(1) as u64),
            stream.read(&mut buf),
        ).await.ok()?.ok()?;
        if n == 0 { break; }
        body.extend_from_slice(&buf[..n]);
        if body.len() > 64 * 1024 { break; }
    }
    let delay = start.elapsed().as_millis() as i64;
    let head_end = body.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(0);
    let head = String::from_utf8_lossy(&body[..head_end]);
    let status = head.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    let body_text = String::from_utf8_lossy(&body[head_end..]).into_owned();
    Some((status, body_text, delay))
}

fn handle_probe(call: &MethodCall) -> Vec<u8> {
    #[derive(Deserialize, Default)]
    struct Params {
        url: String,
        #[serde(rename = "proxy-name")]
        proxy_name: String,
        timeout: i64,
    }
    let params: Params = serde_json::from_value(call.arguments.clone()).unwrap_or_default();
    let url = if params.url.is_empty() { "http://www.gstatic.com/generate_204".to_string() } else { params.url.clone() };
    let future = async move {
        match http_probe(&params.proxy_name, &url, params.timeout).await {
            Some((status, body, delay)) => json!({
                "status-code": status, "delay": delay, "body": body, "url": url,
                "chains": [], "rule": "", "rule-payload": "",
            }),
            None => json!({
                "status-code": 0, "delay": -2i64, "body": "", "url": url,
                "chains": [], "rule": "", "rule-payload": "",
                "error": "connect failed", "message": "connect failed",
            }),
        }
    };
    ok(&call.id, block_on(future).unwrap_or_else(|_| json!({"status-code": 0, "delay": -2})))
}

fn handle_memory_stats(call: &MethodCall) -> Vec<u8> {
    let rss = process_mem_kb("VmRSS:").unwrap_or(0) * 1024;
    // Report the Rust core's own footprint, the way Go reports runtime.MemStats.
    // The App carves this out of the process RSS and shows the remainder as the
    // app, so claiming the whole process here inverted the two numbers.
    let heap_inuse = crate::alloc::allocated_bytes();
    // Thread stacks (tokio workers, the TUN relay, the JNI thread) and the
    // allocator/runtime bookkeeping are not part of the counted heap.
    let stack_inuse = 4 * 1024 * 1024;
    let runtime_other = 2 * 1024 * 1024;
    let heap_idle = 0u64;
    let device_total = device_mem_total().unwrap_or(4 * 1024 * 1024 * 1024);
    let budget = (device_total / 4) as i64;
    let result = json!({
        "rss": rss,
        "heapInuse": heap_inuse,
        "heapIdle": heap_idle,
        "stackInuse": stack_inuse,
        "runtimeOther": runtime_other,
        "budget": budget,
        "gcPercent": 0i32,
        "deviceTotal": device_total,
    });
    crate::jni::emit_log_event(&format!(
        "[rust-core] memory rss={} core_heap={} returning={}",
        rss, heap_inuse, result
    ));
    ok(&call.id, result)
}

/// Total physical RAM, from `/proc/meminfo` (0 when unreadable).
fn device_mem_total() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// Read a kB-valued field from /proc/self/status (e.g. "VmRSS:").
fn process_mem_kb(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            return rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

fn handle_start_log(call: &MethodCall) -> Vec<u8> {
    log_bridge::start();
    ok(&call.id, Value::Bool(true))
}

fn handle_stop_log(call: &MethodCall) -> Vec<u8> {
    log_bridge::stop();
    ok(&call.id, Value::Bool(true))
}

fn handle_watch_route(call: &MethodCall) -> Vec<u8> {
    // The App keeps the route map fresh from two things: this snapshot and the
    // `routeChanged` events the core publishes while a watch is open. Go's core
    // re-reads the picks once a second; without the events the map only moves
    // when something else makes the App call watchRoute again.
    let watch = call.arguments.as_bool().unwrap_or(false);
    if watch {
        start_route_watch();
    } else {
        stop_route_watch();
    }
    let (picks, version) = block_on(route_snapshot()).unwrap_or_else(|_| (serde_json::Map::new(), 0));
    ok(&call.id, route_json(&picks, version))
}

/// The picks last reported to the App, with the monotonic version they carry.
/// A probe is judged against these, so the version must only ever move forward
/// (the App treats a higher stamp as "behind" and a differing one as stale).
static ROUTE_REPORTED: std::sync::Mutex<Option<(serde_json::Map<String, Value>, u64)>> =
    std::sync::Mutex::new(None);
static ROUTE_WATCH_CANCEL: std::sync::Mutex<Option<Arc<tokio::sync::Notify>>> =
    std::sync::Mutex::new(None);
static RCX_WATCH_CANCEL: std::sync::Mutex<Option<Arc<tokio::sync::Notify>>> =
    std::sync::Mutex::new(None);

/// Task handles for the HTTP/SOCKS/mixed inbound listeners opened for the
/// App's system-proxy mode. Kept so stopListener can close the ports.
/// Guards the whole stop→bind→register sequence so two concurrent
/// startListener calls cannot leave an orphan listener holding the port.
static LISTENER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static LISTENER_TASKS: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>> =
    std::sync::Mutex::new(Vec::new());
/// The App calls startListener as a preload BEFORE applying the profile, so
/// no engine exists yet and the ports cannot be bound then. Remember the
/// request and open the listeners once setupConfig has loaded a config.
static LISTENER_WANTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn route_json(picks: &serde_json::Map<String, Value>, version: u64) -> Value {
    json!({
        "core-epoch": crate::runtime_state::core_epoch(),
        "picks-version": version,
        "picks": picks,
    })
}

/// Read the live picks and advance the reported version when they changed.
async fn route_snapshot() -> (serde_json::Map<String, Value>, u64) {
    let picks = match crate::runtime_state::engine().await {
        Some(engine) => {
            let mut map = serde_json::Map::new();
            for (name, group) in &engine.outbounds.groups {
                if let Some(sel) = group.selected() {
                    map.insert(name.clone(), Value::String(sel));
                }
            }
            map
        }
        None => serde_json::Map::new(),
    };
    (picks.clone(), reported_version(&picks))
}

/// The version the App sees for `picks`: stable while they hold, and one step
/// forward the moment any group's selection moves.
fn reported_version(picks: &serde_json::Map<String, Value>) -> u64 {
    let mut reported = ROUTE_REPORTED.lock().unwrap();
    let version = match reported.as_ref() {
        Some((last, v)) if *last == *picks => *v,
        Some((_, v)) => {
            let next = v.wrapping_add(1);
            *reported = Some((picks.clone(), next));
            next
        }
        None => {
            *reported = Some((picks.clone(), 1));
            1
        }
    };
    version
}

fn start_route_watch() {
    stop_route_watch();
    let cancel = Arc::new(tokio::sync::Notify::new());
    *ROUTE_WATCH_CANCEL.lock().unwrap() = Some(cancel.clone());
    let Some(rt) = crate::jni::tokio_runtime() else { return };
    rt.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
        ticker.tick().await; // the first tick fires immediately
        let (_, mut last_version) = route_snapshot().await;
        let mut last_epoch = crate::runtime_state::core_epoch();
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = cancel.notified() => return,
            }
            let (picks, version) = route_snapshot().await;
            let epoch = crate::runtime_state::core_epoch();
            if version == last_version && epoch == last_epoch {
                continue;
            }
            last_version = version;
            last_epoch = epoch;
            crate::jni::emit_event_json(
                &json!({
                    "type": "routeChanged",
                    "data": route_json(&picks, version),
                })
                .to_string(),
            );
        }
    });
}

fn stop_route_watch() {
    if let Some(cancel) = ROUTE_WATCH_CANCEL.lock().unwrap().take() {
        cancel.notify_one();
    }
}

/// Publish rcxStatus every 500 ms while an engine is running, mirroring
/// Go's `publishInterval` (core/rcx/engine.go). The App only pulls a status
/// on connect/push/action; without these pushes the auto-route page never
/// moves on its own. Skipped while no engine is installed, so a failed
/// config load does not spam the App with empty statuses.
fn start_rcx_watch() {
    stop_rcx_watch();
    let cancel = Arc::new(tokio::sync::Notify::new());
    *RCX_WATCH_CANCEL.lock().unwrap() = Some(cancel.clone());
    let Some(rt) = crate::jni::tokio_runtime() else {
        crate::jni::emit_log_event("[rust-core] rcx watch not started: no tokio runtime");
        return;
    };
    rt.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(500));
        ticker.tick().await; // the first tick fires immediately
        // Go publishes the first dirty status at once, then only on change
        // and at most every 500 ms (engine.go:184): the first tick here is
        // the immediate publish, later ticks need the dirty flag.
        let mut first = true;
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = cancel.notified() => return,
            }
            // One machine tick per loop: sync + settle + save gate; the
            // tick returns whether a status publish is due.
            let dirty = first || crate::mobile::rcx::tick().await;
            first = false;
            if !dirty {
                continue;
            }
            let status = crate::mobile::rcx::status().await;
            if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
                crate::jni::emit_event_json(
                    &json!({ "type": "rcxStatus", "data": status }).to_string(),
                );
            }
        }
    });
}

fn stop_rcx_watch() {
    if let Some(cancel) = RCX_WATCH_CANCEL.lock().unwrap().take() {
        cancel.notify_one();
    }
}

fn handle_clear_effect(call: &MethodCall) -> Vec<u8> {
    // No persistent provider cache in this slice; acknowledged.
    ok(&call.id, Value::String(String::new()))
}

fn handle_update_external_provider(call: &MethodCall) -> Vec<u8> {
    // Provider reload would re-fetch the subscription; in this slice the data
    // is loaded once at config time. Acknowledge so the UI does not hang.
    ok(&call.id, Value::String(String::new()))
}

fn handle_validate_proxies(call: &MethodCall) -> Vec<u8> {
    let mappings = call.arguments.as_array().cloned().unwrap_or_default();
    let results: Vec<String> = mappings.iter().map(|m| {
        let obj = match m.as_object() { Some(o) => o, None => return "invalid proxy".to_string() };
        let kind = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let supported = matches!(kind, "direct" | "reject" | "ss" | "shadowsocks" | "ssr" | "vmess" | "vless" | "trojan" | "snell" | "http" | "socks5");
        if !supported {
            return format!("unsupported proxy type: {}", kind);
        }
        if obj.get("name").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
            return "proxy name is required".to_string();
        }
        String::new()
    }).collect();
    ok(&call.id, json!(results))
}

/// Mirror Go's `handleValidateFilters`: each filter is a set of regex parts
/// separated by backticks; the result list carries, per filter, the first
/// compile error or an empty string.
fn handle_validate_filters(call: &MethodCall) -> Vec<u8> {
    let filters = call.arguments.as_array().cloned().unwrap_or_default();
    let results: Vec<String> = filters
        .iter()
        .map(|f| {
            let text = f.as_str().unwrap_or("");
            for part in text.split('`') {
                if let Err(e) = regex::Regex::new(part) {
                    return e.to_string();
                }
            }
            String::new()
        })
        .collect();
    ok(&call.id, json!(results))
}

/// Mirror Go's `handleBuildProfile`: merge the profile with the App's
/// overlay and write the result into the spill directory (`<home>/responses`),
/// returning its path for the host to read back.
fn handle_build_profile(call: &MethodCall) -> Vec<u8> {
    let path = call.arguments.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let overlay = call.arguments.get("overlay").and_then(|v| v.as_str()).unwrap_or("");
    let merged = (|| -> Result<String, String> {
        let profile_text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        profile_base::merge_profile_base(&profile_text, overlay)
    })();
    let merged = match merged {
        Ok(m) => m,
        Err(e) => return err(&call.id, "core_error", e),
    };
    let Some(home) = home_dir() else {
        return err(&call.id, "core_error", "core home dir not set".to_string());
    };
    let dir = home.join("responses");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return err(&call.id, "core_error", e.to_string());
    }
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = format!(
        "profile-{}-{}.yaml",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let out = dir.join(name);
    match std::fs::write(&out, merged) {
        Ok(()) => ok(&call.id, Value::String(out.to_string_lossy().into_owned())),
        Err(e) => err(&call.id, "core_error", e.to_string()),
    }
}

/// Rate-limited delay-test diagnostics so a log export shows node failures.
fn delay_diag(message: &str) {
    static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 10 {
        crate::jni::emit_log_event(&format!("[rust-core] delay: {}", message));
    }
}

fn handle_test_delay(call: &MethodCall) -> Vec<u8> {
    #[derive(Deserialize, Default)]
    struct Params {
        #[serde(rename = "proxy-name")]
        proxy_name: String,
        #[serde(rename = "test-url")]
        test_url: String,
        timeout: i64,
    }
    let params: Params = serde_json::from_value(call.arguments.clone()).unwrap_or_default();
    let name = params.proxy_name.clone();
    let url = if params.test_url.is_empty() {
        "http://www.gstatic.com/generate_204".to_string()
    } else {
        params.test_url.clone()
    };
    let timeout_ms = if params.timeout > 0 { params.timeout } else { 5000 };
    crate::jni::emit_log_event(&format!("[rust-core] delay: start {} {}", name, url));
    let future = async move {
        let engine = match crate::runtime_state::engine().await {
            Some(e) => e,
            None => {
                return json!({"url": url, "name": name, "value": -2, "message": "not initialized"});
            }
        };
        let delay = measure_delay(&engine, &name, &url, timeout_ms).await;
        match delay {
            Some(ms) => {
                crate::jni::emit_log_event(&format!("[rust-core] delay: end {} = {}ms", name, ms));
                json!({"url": url, "name": name, "value": ms})
            }
            None => {
                delay_diag(&format!("{} -> {} failed", name, url));
                json!({"url": url, "name": name, "value": -2, "message": "connect failed"})
            }
        }
    };
    ok(&call.id, block_on(future).unwrap_or_else(|_| json!({"value": -2})))
}

async fn measure_delay(
    engine: &std::sync::Arc<crate::tunnel::Engine>,
    name: &str,
    url: &str,
    timeout_ms: i64,
) -> Option<i32> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The App's default test URL is https://...; plain http:// is supported too.
    let (scheme, rest) = url.split_once("://")?;
    let use_tls = match scheme {
        "http" => false,
        "https" => true,
        other => {
            delay_diag(&format!("{} unsupported scheme '{}'", name, other));
            return None;
        }
    };
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?;
    let default_port = if use_tls { 443 } else { 80 };
    let port: u16 = authority
        .split(':')
        .nth(1)
        .and_then(|p| p.parse().ok())
        .unwrap_or(default_port);
    let target = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => crate::common::TargetAddr::Ip(ip, port),
        Err(_) => crate::common::TargetAddr::Domain(host.to_string(), port),
    };
    let path = format!("/{}", rest.split_once('/').map(|(_, p)| p).unwrap_or(""));
    let timeout = std::time::Duration::from_millis(timeout_ms as u64);

    let stream = match tokio::time::timeout(timeout, engine.dial_named(name, &target)).await {
        Err(_) => {
            delay_diag(&format!("{} dial {} timed out", name, target.address()));
            return None;
        }
        Ok(Err(e)) => {
            delay_diag(&format!("{} dial {} failed: {}", name, target.address(), e));
            return None;
        }
        Ok(Ok(s)) => s,
    };

    let mut stream = if use_tls {
        // The Go kernel's delay probe does not verify the target certificate and
        // speaks HTTP/1.1, so the target must not negotiate HTTP/2.
        match tokio::time::timeout(timeout, crate::adapter::tls::connect_tls_http1(host, stream, false)).await {
            Err(_) => {
                delay_diag(&format!("{} tls handshake timed out", name));
                return None;
            }
            Ok(Err(e)) => {
                delay_diag(&format!("{} tls handshake failed: {}", name, e));
                return None;
            }
            Ok(Ok(s)) => s,
        }
    } else {
        stream
    };

    let start = std::time::Instant::now();
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", path, authority);
    match tokio::time::timeout(timeout, stream.write_all(request.as_bytes())).await {
        Err(_) => {
            delay_diag(&format!("{} request write timed out", name));
            return None;
        }
        Ok(Err(e)) => {
            delay_diag(&format!("{} request write failed: {}", name, e));
            return None;
        }
        Ok(Ok(_)) => {}
    }

    let mut buf = [0u8; 64];
    let n = match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
        Err(_) => {
            delay_diag(&format!("{} response read timed out", name));
            return None;
        }
        Ok(Err(e)) => {
            delay_diag(&format!("{} response read failed: {}", name, e));
            return None;
        }
        Ok(Ok(n)) => n,
    };
    if n == 0 {
        delay_diag(&format!("{} empty response", name));
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    if text.contains(" 200 ") || text.contains(" 204 ") {
        Some(start.elapsed().as_millis() as i32)
    } else {
        delay_diag(&format!(
            "{} unexpected status: {:?}",
            name,
            text.lines().next().unwrap_or("")
        ));
        None
    }
}

enum ProbeError {
    Timeout,
    Other,
}

async fn timed<T>(
    timeout: std::time::Duration,
    stage: &str,
    fut: impl std::future::Future<Output = std::io::Result<T>>,
) -> Result<T, ProbeError> {
    match tokio::time::timeout(timeout, fut).await {
        Err(_) => {
            probe_diag(&format!("{}: timeout after {:?}", stage, timeout));
            Err(ProbeError::Timeout)
        }
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            // Previously the IO error was swallowed, leaving only a bare
            // "unavailable" with no clue which stage failed. Surface it.
            probe_diag(&format!("{}: {}", stage, e));
            Err(ProbeError::Other)
        }
    }
}

fn probe_diag(message: &str) {
    static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 200 {
        crate::jni::emit_log_event(&format!("[rust-core] probe: {}", message));
    }
}

fn handle_get_traffic(call: &MethodCall, total: bool) -> Vec<u8> {
    let snap = crate::runtime_state::traffic_snapshot(total);
    if total {
        static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
        let should_log = {
            let mut last = LAST.lock().unwrap();
            let due = last.map_or(true, |t| t.elapsed().as_secs() >= 10);
            if due {
                *last = Some(std::time::Instant::now());
            }
            due
        };
        if should_log {
            crate::jni::emit_log_event(&format!("[rust-core] getTotalTraffic: up={} down={}", snap.up, snap.down));
        }
    }
    ok(&call.id, json!(snap))
}

fn handle_force_gc(call: &MethodCall) -> Vec<u8> {
    // Go's forceGc invalidates cached proxy dialers and frees OS memory.
    // This kernel creates a fresh dialer per connection, so there is no
    // dialer cache to invalidate; what can be reclaimed is the DNS cache
    // (both resolvers) and the allocator's free pages.
    let _ = block_on(async {
        if let Some(engine) = crate::runtime_state::engine().await {
            engine.resolver.clear_cache();
        }
    });
    crate::dns::clear_shared_cache();
    // Bionic (Android) has no malloc_trim; the Linux CI build exercises
    // the real path.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
    crate::jni::emit_log_event("[rust-core] forceGc: DNS caches cleared");
    ok(&call.id, Value::Bool(true))
}

fn handle_reset_traffic(call: &MethodCall) -> Vec<u8> {
    // Go resets the statistic manager's totals; here that is the shared
    // traffic counters plus the persisted traffic history the dashboard
    // reads. Live connections keep flowing — only the counters restart.
    crate::runtime_state::traffic().reset();
    traffic_history::reset();
    ok(&call.id, Value::Bool(true))
}

fn handle_clear_dns_cache(call: &MethodCall) -> Vec<u8> {
    // A network change clears rather than waits out the TTLs: the
    // resolver serves an expired entry once more before refreshing it.
    let _ = block_on(async {
        if let Some(engine) = crate::runtime_state::engine().await {
            engine.resolver.clear_cache();
        }
    });
    crate::dns::clear_shared_cache();
    ok(&call.id, Value::Bool(true))
}

fn handle_encode_share_links(call: &MethodCall) -> Vec<u8> {
    let mappings = call.arguments.as_array().cloned().unwrap_or_default();
    ok(&call.id, json!(share_links::encode_links(&mappings)))
}

fn handle_convert_proxies(call: &MethodCall) -> Vec<u8> {
    // The App passes a path to a file containing either a YAML config or a
    // list of share links. Return the proxies as a list of maps.
    let arg = call.arguments.as_str().unwrap_or("");
    let text = read_config_text(arg);
    let mut proxies: Vec<serde_json::Value> = Vec::new();

    // First try a YAML config with a `proxies:` list.
    if let Ok(value) = serde_yaml::from_str::<serde_json::Value>(&text) {
        if let Some(arr) = value.get("proxies").and_then(|v| v.as_array()) {
            proxies.extend(arr.iter().cloned());
        }
    }

    // Otherwise treat each non-empty, non-YAML line as a share link.
    if proxies.is_empty() {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.contains(':') && !line.contains("://") {
                continue;
            }
            let decoded = share_links::decode_lines(&[line.to_string()]);
            if let Some(first) = decoded.first() {
                proxies.extend(first.iter().map(|m| serde_json::Value::Object(m.clone())));
            }
        }
    }
    ok(&call.id, json!(proxies))
}

fn handle_decode_share_links(call: &MethodCall) -> Vec<u8> {
    let lines: Vec<String> = call.arguments.as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    ok(&call.id, json!(share_links::decode_lines(&lines)))
}

fn handle_get_config(call: &MethodCall) -> Vec<u8> {
    let path = call.arguments.as_str().map(str::to_string);
    let future = async move { crate::runtime_state::read_raw_config(path.as_deref()).await };
    finish_fallible(&call.id, block_on(future))
}

fn fallible_err(id: &str, message: &str) -> Vec<u8> {
    encode(MethodResponse {
        id: id.to_string(),
        result: Value::Null,
        error: Some(MethodError {
            code: "config_error".into(),
            message: message.to_string(),
            details: None,
        }),
    })
}

/// Collapse the nested Result from block_on into a withFallible response.
fn finish_fallible(id: &str, result: Result<Result<Value, String>, String>) -> Vec<u8> {
    match result {
        Ok(Ok(value)) => ok(id, value),
        Ok(Err(e)) => fallible_err(id, &e),
        Err(e) => fallible_err(id, &e),
    }
}

fn handle_get_profile_base(call: &MethodCall) -> Vec<u8> {
    let path = call.arguments.as_str().unwrap_or("").to_string();
    let future = async move {
        // Go hashes the file's raw bytes and strips the sections the core
        // re-injects at merge time (proxies / proxy-groups / rules /
        // sub-rules). Returning them here would double-count them in the App
        // and duplicate the profile's rules in the generated overlay.
        let bytes = if path.is_empty() {
            let active = crate::runtime_state::config_path()
                .await
                .ok_or_else(|| "no config applied".to_string())?;
            std::fs::read(&active).map_err(|e| e.to_string())?
        } else {
            std::fs::read(&path).map_err(|e| e.to_string())?
        };
        let digest = sha256_hex(&bytes);
        let text = String::from_utf8_lossy(&bytes);
        let mut value: Value =
            serde_yaml::from_str(&text).map_err(|e| format!("parse profile: {}", e))?;
        let count = |key: &str| {
            value
                .get(key)
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0)
        };
        let counts = (
            count("proxies"),
            count("proxy-groups"),
            count("rules"),
        );
        let match_rules = profile_base::match_rules_of(&value);
        if let Some(obj) = value.as_object_mut() {
            for section in ["proxies", "proxy-groups", "rules", "sub-rules"] {
                obj.remove(section);
            }
        }
        Ok::<_, String>(json!({
            "config": value,
            "digest": digest,
            "match-rules": match_rules,
            "proxies": counts.0,
            "proxy-groups": counts.1,
            "rules": counts.2,
        }))
    };
    finish_fallible(&call.id, block_on(future))
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 0x0f) as usize] as char);
    }
    out
}

fn handle_get_profile_outbounds(call: &MethodCall) -> Vec<u8> {
    let path = call.arguments.as_str().map(str::to_string);
    let future = async move {
        let value = crate::runtime_state::read_raw_config(path.as_deref()).await?;
        let extract = |key: &str| -> Vec<serde_json::Value> {
            value.get(key).and_then(|v| v.as_array()).map(|arr| arr.iter().map(|item| {
                json!({
                    "name": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    "type": item.get("type").and_then(|v| v.as_str()).unwrap_or(""),
                })
            }).collect()).unwrap_or_default()
        };
        Ok::<_, String>(json!({
            "proxies": extract("proxies"),
            "proxy-groups": extract("proxy-groups"),
        }))
    };
    finish_fallible(&call.id, block_on(future))
}

fn handle_get_proxy_definition(call: &MethodCall) -> Vec<u8> {
    let name = call.arguments.as_str().unwrap_or("").to_string();
    let future = async move {
        let value = crate::runtime_state::read_raw_config(None).await.unwrap_or(Value::Null);
        let find = |key: &str| -> Option<serde_json::Value> {
            value.get(key).and_then(|v| v.as_array()).and_then(|arr| {
                arr.iter().find(|item| item.get("name").and_then(|n| n.as_str()) == Some(&name)).cloned()
            })
        };
        Ok(find("proxies").or_else(|| find("proxy-groups")).unwrap_or(Value::Null))
    };
    finish_fallible(&call.id, block_on(future))
}

fn handle_external_providers(call: &MethodCall) -> Vec<u8> {
    let future = async {
        match crate::runtime_state::engine().await {
            Some(engine) => engine.proxy_providers.external_provider_json(),
            None => json!([]),
        }
    };
    ok(&call.id, block_on(future).unwrap_or_else(|_| json!([])))
}

fn handle_external_provider(call: &MethodCall) -> Vec<u8> {
    let name = call.arguments.as_str().unwrap_or("").to_string();
    let future = async move {
        match crate::runtime_state::engine().await {
            Some(engine) => engine.proxy_providers.external_provider_named(&name)
                .unwrap_or(Value::Null),
            None => Value::Null,
        }
    };
    ok(&call.id, block_on(future).unwrap_or(Value::Null))
}

fn handle_update_dns(call: &MethodCall) -> Vec<u8> {
    // The App passes the device's current DNS servers as one
    // comma-separated string; empty means "system default". Go updates
    // the system resolver and flushes its cache; here the live engine's
    // resolver (and the pre-config fallback) get the same servers, and
    // both caches are flushed so stale answers do not survive the
    // network change. Only parseable host[:port]/IP entries take effect;
    // the resolver's upstreams() already filters the rest, and an empty
    // list falls back to the public resolvers.
    let value = call.arguments.as_str().unwrap_or("");
    let servers: Vec<String> = value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let _ = block_on({
        let servers = servers.clone();
        async move {
            if let Some(engine) = crate::runtime_state::engine().await {
                engine.resolver.set_nameservers(servers);
            }
        }
    });
    let count = servers.len();
    crate::dns::set_shared_nameservers(servers);
    crate::jni::emit_log_event(&format!("[rust-core] updateDns: {} server(s)", count));
    ok(&call.id, Value::Bool(true))
}

fn handle_get_connections(call: &MethodCall) -> Vec<u8> {
    let future = async {
        match crate::runtime_state::engine().await {
            Some(engine) => engine.connections.snapshot_json().await,
            None => json!({"uploadTotal": 0, "downloadTotal": 0, "connections": [], "memory": 0}),
        }
    };
    ok(&call.id, block_on(future).unwrap_or_else(|_| json!({"connections": []})))
}

fn handle_get_chain_reports(call: &MethodCall) -> Vec<u8> {
    let future = async {
        match crate::runtime_state::engine().await {
            Some(engine) => serde_json::to_value(engine.config.chain_reports())
                .unwrap_or(Value::Null),
            None => Value::Array(Vec::new()),
        }
    };
    ok(&call.id, block_on(future).unwrap_or(Value::Array(Vec::new())))
}

fn handle_connection_count(call: &MethodCall) -> Vec<u8> {
    let future = async {
        match crate::runtime_state::engine().await {
            Some(engine) => engine.connections.count().await,
            None => 0,
        }
    };
    ok(&call.id, json!(block_on(future).unwrap_or(0)))
}

fn handle_close_connections(call: &MethodCall) -> Vec<u8> {
    let future = async {
        if let Some(engine) = crate::runtime_state::engine().await {
            engine.close_connections().await;
        }
    };
    let _ = block_on(future);
    ok(&call.id, Value::Bool(true))
}

fn handle_close_connection(call: &MethodCall) -> Vec<u8> {
    let id = call.arguments.as_str().unwrap_or("").to_string();
    let future = async move {
        match crate::runtime_state::engine().await {
            Some(engine) => engine.connections.close(&id).await,
            None => false,
        }
    };
    ok(&call.id, Value::Bool(block_on(future).unwrap_or(false)))
}

/// Merge a profile file with the App's overlay (Go's `mergeProfileBase`) and
/// write the result to the running config path, `<home>/config.yaml`, like
/// Go's `loadConfigWithBase` does. Returns that path on success.
fn merge_base_to_running_config(profile_path: &str, overlay: &str) -> Result<String, String> {
    let profile_text = std::fs::read_to_string(profile_path).map_err(|e| e.to_string())?;
    let merged = profile_base::merge_profile_base(&profile_text, overlay)?;
    let home = home_dir().ok_or_else(|| "core home dir not set".to_string())?;
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    let target = home.join("config.yaml");
    let tmp = home.join(".config-merged.yaml");
    std::fs::write(&tmp, &merged).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
    crate::jni::emit_log_event(&format!(
        "[rust-core] setupConfig base: merged {} + overlay -> {}",
        profile_path,
        target.display()
    ));
    Ok(target.to_string_lossy().into_owned())
}

#[cfg(windows)]
fn handle_desktop_update_config(call: &MethodCall) -> Vec<u8> {
    let current = block_on(async {
        let path = crate::runtime_state::config_path().await?;
        let engine = crate::runtime_state::engine().await?;
        let selected: serde_json::Map<String, Value> = engine.outbounds.groups.iter()
            .filter_map(|(name, group)| group.selected().map(|selected| (name.clone(), json!(selected))))
            .collect();
        Some((path, selected))
    });
    let (path, selected) = match current {
        Ok(Some(current)) => current,
        Ok(None) => return ok(&call.id, json!("")),
        Err(error) => return ok(&call.id, json!(error)),
    };
    let overlay = (|| -> Result<String, String> {
        let mut config = crate::runtime_state::raw_config_json_at(&path.to_string_lossy())?;
        let config = config.as_object_mut().ok_or("running config must be an object")?;
        for section in ["proxies", "proxy-groups", "sub-rules", "rules"] {
            config.remove(section);
        }
        let patch = call.arguments.as_object().ok_or("updateConfig requires an object")?;
        for (key, value) in patch {
            if key == "tun" {
                if let (Some(existing), Some(update)) = (config.get_mut(key).and_then(Value::as_object_mut), value.as_object()) {
                    existing.extend(update.clone());
                    continue;
                }
            }
            config.insert(key.clone(), value.clone());
        }
        serde_yaml::to_string(config).map_err(|error| error.to_string())
    })();
    let overlay = match overlay {
        Ok(overlay) => overlay,
        Err(error) => return ok(&call.id, json!(error)),
    };
    handle_setup_config(&MethodCall {
        id: call.id.clone(),
        method: "setupConfig".into(),
        arguments: json!({"base": {"path": path, "overlay": overlay}, "selected-map": selected}),
    })
}

fn handle_setup_config(call: &MethodCall) -> Vec<u8> {
    // The App sends the whole routing layer (profiles, scenarios, per-group
    // bindings) here as `rcx`. Storing it makes the auto-route library and
    // scenario toggle work from the first profile apply, not only after a
    // later rcxSetPolicy call.
    if let Some(rcx) = call.arguments.get("rcx") {
        crate::mobile::rcx::set_layer(rcx.clone());
    }
    // Arguments: {"base":{"path":"...","overlay":"..."},"test-url":"...","selected-map":{...}}
    //
    // When the App sends a base, the config to load is NOT the profile file
    // alone: Go merges it with the overlay (patch settings, added rules,
    // injected providers) first. Loading the raw profile discarded all of
    // that, so App-side settings silently never took effect.
    let mut effective_path: Option<String> = None;
    if let Some(base) = call.arguments.get("base") {
        let profile_path = base.get("path").and_then(|p| p.as_str()).unwrap_or("");
        if !profile_path.is_empty() {
            let overlay = base.get("overlay").and_then(|o| o.as_str()).unwrap_or("");
            match merge_base_to_running_config(profile_path, overlay) {
                Ok(merged_path) => effective_path = Some(merged_path),
                Err(e) => {
                    crate::jni::emit_log_event(&format!(
                        "[rust-core] setupConfig base merge FAILED: {}",
                        e
                    ));
                    return ok(&call.id, Value::String(e));
                }
            }
        }
    }
    let path = effective_path
        .as_deref()
        .or_else(|| {
            call.arguments
                .get("base")
                .and_then(|b| b.get("path"))
                .and_then(|p| p.as_str())
                .filter(|p| !p.is_empty())
        })
        .or_else(|| call.arguments.get("path").and_then(|p| p.as_str()));

    let Some(path) = path else {
        // No path supplied. That is how the App sends a generated profile: it
        // assembles the YAML (subscription, script, overrides) and writes it to
        // `<home>/config.yaml` first. Loading that file is what makes a profile
        // or script switch take effect — keeping the previous engine is why a
        // switch looked like it did nothing. Only when the file is absent (a
        // plain service restart) do we keep the engine that is already running.
        let selected: Vec<(String, String)> = call
            .arguments
            .get("selected-map")
            .and_then(|v| v.as_object())
            .map(|m| m.iter().filter_map(|(g, p)| p.as_str().map(|s| (g.clone(), s.to_string()))).collect())
            .unwrap_or_default();
        let future = async move {
            let config_file = home_dir().map(|h| h.join("config.yaml"));
            if let Some(file) = config_file.filter(|f| f.is_file()) {
                let file = file.to_string_lossy().into_owned();
                crate::jni::emit_log_event(&format!(
                    "[rust-core] setupConfig no-path: applying {}",
                    file
                ));
                if let Err(e) = crate::runtime_state::apply_config_from_path(&file, false).await {
                    return e;
                }
                if let Some(engine) = crate::runtime_state::engine().await {
                    let mut applied = 0;
                    for (group, proxy) in selected {
                        if engine.outbounds.force_selection(&group, &proxy) {
                            applied += 1;
                        }
                    }
                    crate::jni::emit_log_event(&format!(
                        "[rust-core] setupConfig no-path: applied {} selection(s), {} proxies / {} groups",
                        applied,
                        engine.outbounds.outbounds.len(),
                        engine.outbounds.groups.len()
                    ));
                }
                return String::new();
            }
            match crate::runtime_state::engine().await {
                Some(engine) => {
                    for (group, proxy) in selected {
                        engine.outbounds.force_selection(&group, &proxy);
                    }
                    crate::jni::emit_log_event("[rust-core] setupConfig no-path: kept existing engine");
                }
                None => {
                    crate::jni::emit_log_event("[rust-core] setupConfig no-path: no engine, using default");
                    let _ = crate::runtime_state::apply_config(
                        crate::config::Config::default(),
                        std::path::PathBuf::from("config.yaml"),
                        std::path::PathBuf::from("."),
                    )
                    .await;
                }
            }
            String::new()
        };
        let outcome = match block_on(future) {
            Ok(message) => ok(&call.id, Value::String(message)),
            Err(e) => ok(&call.id, Value::String(e)),
        };
        // startListener may have been preloaded before the config existed;
        // open the ports now that a config has been applied.
        if let Err(error) = maybe_open_deferred_listeners() {
            return ok(&call.id, json!(error));
        }
        start_rcx_watch();
        return outcome;
    };

    // The App sends the user's current selection for every selector group
    // together with the config path. Go applies this with patchSelectGroup()
    // right after loading the config; without it every group falls back to its
    // first member (usually DIRECT), so no traffic ever reaches a proxy.
    let selected: Vec<(String, String)> = call
        .arguments
        .get("selected-map")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(group, proxy)| proxy.as_str().map(|p| (group.clone(), p.to_string())))
                .collect()
        })
        .unwrap_or_default();

    let path_owned = path.to_string();
    let diag_path = path_owned.clone();
    // A base-merged config is a ready config: scenario routes are
    // skipped for it (Go's `params.Base != nil` early return).
    let skip_routes = effective_path.is_some();
    let future = async move {
        let result =
            crate::runtime_state::apply_config_from_path(&path_owned, skip_routes).await;
        if result.is_ok() {
            if let Some(engine) = crate::runtime_state::engine().await {
                // Mirror Go's patchSelectGroup after a config load.
                let mut applied = 0;
                let mut missing = Vec::new();
                for (group, proxy) in &selected {
                    if engine.outbounds.force_selection(group, proxy) {
                        applied += 1;
                    } else {
                        missing.push(group.clone());
                    }
                }
                crate::jni::emit_log_event(&format!(
                    "[rust-core] setupConfig selected-map: {} applied, {} missing ({})",
                    applied,
                    missing.len(),
                    missing.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
                ));
                let msg = format!(
                    "[rust-core] config applied: {} proxies, {} groups, {} rules",
                    engine.outbounds.outbounds.len(),
                    engine.outbounds.groups.len(),
                    engine.rules.rules.len()
                );
                tracing::info!("{}", msg);
                crate::jni::emit_log_event(&msg);
                // Show the MATCH fallback group's kind and first members so a
                // chain ending in DIRECT is visible in one line.
                if let Some(target) = crate::runtime_state::engine().await
                    .and_then(|e| e.rules.rules.iter().rev()
                        .find(|r| matches!(r.kind, crate::rules::RuleKind::Match))
                        .map(|r| r.target.clone()))
                {
                    let detail = engine.outbounds.groups.get(&target).map(|g| format!(
                        "kind={} members={:?} selected={:?}",
                        g.kind,
                        g.members.iter().take(5).cloned().collect::<Vec<_>>(),
                        g.selected()
                    )).unwrap_or_else(|| "not a group".to_string());
                    let resolved = engine.outbounds.resolve(&target).await;
                    crate::jni::emit_log_event(&format!(
                        "[rust-core] MATCH target={} {} resolved={}",
                        target, detail, resolved
                    ));
                }
            }
        }
        result
    };
    // Emit the path we are reading to aid diagnosis.
    crate::jni::emit_log_event(&format!("[rust-core] setupConfig reading path: {}", diag_path));
    let outcome = match block_on(future) {
        Ok(Ok(())) => ok(&call.id, Value::String(String::new())),
        Ok(Err(e)) => {
            crate::jni::emit_log_event(&format!("[rust-core] setupConfig FAILED: {}", e));
            ok(&call.id, Value::String(e))
        }
        Err(e) => ok(&call.id, Value::String(e)),
    };
    // The App preloads startListener before the config exists. Now that a
    // config is loaded, open the local proxy ports it asked for so system-
    // proxy traffic (browser / Google apps) is not sent to a dead port.
    if let Err(error) = maybe_open_deferred_listeners() {
        return ok(&call.id, json!(error));
    }
    start_rcx_watch();
    outcome
}

/// Download a GeoX resource and reload the active engine so its rules pick up
/// the new geoip/geosite data. Returns an empty string on success.
fn handle_update_geo_data(call: &MethodCall) -> Vec<u8> {
    let geo_type = call.arguments.as_str().unwrap_or("").to_string();
    // The future reports whether the engine was actually reloaded, so the
    // deferred listener reopen below only runs when a new engine exists.
    let future = async move {
        let home = match home_dir() {
            Some(h) => h,
            None => return ("core home dir not set".to_string(), false),
        };
        match crate::geo::download_geo(&geo_type, &home).await {
            Ok(n) => {
                crate::jni::emit_log_event(&format!(
                    "[rust-core] updateGeoData {} ok ({} bytes)",
                    geo_type, n
                ));
                // Reload the engine so GEOIP/GEOSITE rules use the fresh data.
                let path = crate::runtime_state::config_path().await;
                if let Some(path) = path {
                    let path = path.to_string_lossy().into_owned();
                    if let Err(e) = crate::runtime_state::apply_config_from_path(&path, false).await {
                        crate::jni::emit_log_event(&format!(
                            "[rust-core] updateGeoData reload failed: {}",
                            e
                        ));
                        (String::new(), false)
                    } else {
                        crate::jni::emit_log_event("[rust-core] updateGeoData engine reloaded");
                        (String::new(), true)
                    }
                } else {
                    (String::new(), false)
                }
            }
            Err(e) => {
                crate::jni::emit_log_event(&format!("[rust-core] updateGeoData {} failed: {}", geo_type, e));
                (e, false)
            }
        }
    };
    match block_on(future) {
        Ok((message, reloaded)) => {
            if reloaded {
                if let Err(error) = maybe_open_deferred_listeners() {
                    return ok(&call.id, json!(error));
                }
                start_rcx_watch();
            }
            ok(&call.id, Value::String(message))
        }
        Err(e) => ok(&call.id, Value::String(e)),
    }
}

/// Apply per-run overrides (test-url, selected-map, skip-cert-verify) to the
/// running engine. The App calls this on every service start; replacing the
/// engine here would throw away the loaded profile and its strategy groups.
fn handle_quick_setup(call: &MethodCall) -> Vec<u8> {
    let selected: Vec<(String, String)> = call
        .arguments
        .get("selected-map")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(group, proxy)| {
                    proxy.as_str().map(|p| (group.clone(), p.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let applied = selected.len();
    // The future reports whether it installed a fresh engine (the no-engine
    // fallback), so the deferred listener reopen below only runs then:
    // applying selections to the running engine changes no ports.
    let future = async move {
        match crate::runtime_state::engine().await {
            Some(engine) => {
                for (group, proxy) in selected {
                    engine.outbounds.force_selection(&group, &proxy);
                }
                crate::jni::emit_log_event(&format!(
                    "[rust-core] quickSetup: applied {} selection(s), keeping {} proxies / {} groups",
                    applied,
                    engine.outbounds.outbounds.len(),
                    engine.outbounds.groups.len()
                ));
                Ok(false)
            }
            None => {
                let config = crate::config::Config::default();
                let _ = crate::runtime_state::apply_config(
                    config,
                    std::path::PathBuf::from("config.yaml"),
                    std::path::PathBuf::from("."),
                )
                .await;
                Ok(true)
            }
        }
    };
    match block_on(future) {
        Ok(Ok(installed)) => {
            if installed {
                if let Err(error) = maybe_open_deferred_listeners() {
                    return ok(&call.id, json!(error));
                }
                start_rcx_watch();
            }
            ok(&call.id, Value::String(String::new()))
        }
        Ok(Err(e)) => ok(&call.id, Value::String(e)),
        Err(e) => ok(&call.id, Value::String(e)),
    }
}

/// Inline block_on for the small setup futures (they run on a dedicated thread
/// in the JNI path; this keeps `invoke` synchronous as gomobile expects).
/// Open the configured inbound listeners (HTTP/SOCKS/mixed/REST) so the App's
/// system-proxy mode has a local proxy to send browser/app traffic to. Without
/// this, Android's HTTP proxy points at a port nobody listens on and every
/// proxied app fails, while the core's own dial_named probes still work.
fn handle_start_listener(call: &MethodCall) -> Vec<u8> {
    LISTENER_WANTED.store(true, Ordering::Relaxed);
    let opened = open_inbound_listeners().unwrap_or_else(|error| {
        crate::jni::emit_log_event(&format!("[rust-core] startListener failed: {error}"));
        false
    });
    ok(&call.id, Value::Bool(opened))
}

/// Reopen the inbound listeners after an engine install, when the App asked
/// for them before a config existed. This is the single deferred-open point:
/// every handler that installs a new engine (setupConfig, updateGeoData,
/// quickSetup's fallback engine) calls it instead of duplicating the check,
/// so a config switch can neither leave the system proxy pointed at a dead
/// port nor leave stale listeners bound after the ports changed.
pub(crate) fn maybe_open_deferred_listeners() -> Result<(), String> {
    if LISTENER_WANTED.load(Ordering::Relaxed) {
        open_inbound_listeners()?;
    }
    Ok(())
}

/// Bind the configured inbound ports using the currently loaded engine.
/// Returns true when at least one listener was opened, false when no config
/// is loaded yet (the deferred call after setupConfig will retry).
fn open_inbound_listeners() -> Result<bool, String> {
    let _guard = LISTENER_LOCK.lock().unwrap();
    stop_listener_tasks();
    // The listener tasks are spawned with tokio::spawn inside spawn_listeners,
    // so they live on whichever runtime is driving this future. A throwaway
    // block_on runtime would be dropped on return and close the ports again;
    // use the App's persistent runtime so the proxy port stays open.
    let Some(rt) = crate::jni::tokio_runtime() else {
        crate::jni::emit_log_event("[rust-core] startListener failed: no runtime");
        return Err("startListener failed: no runtime".into());
    };
    let result: Result<Vec<tokio::task::JoinHandle<()>>, String> = rt.block_on(async {
        let engine = match crate::runtime_state::engine().await {
            Some(e) => e,
            None => return Err("no engine loaded".to_string()),
        };
        let config_path = crate::runtime_state::config_path()
            .await
            .unwrap_or_else(|| PathBuf::from("config.yaml"));
        let state = crate::AppState {
            engine: tokio::sync::RwLock::new(engine),
            config_path: tokio::sync::RwLock::new(config_path),
            traffic: crate::runtime_state::traffic(),
        };
        Ok(crate::spawn_listeners(Arc::new(state)).await)
    });
    match result {
        Ok(handles) => {
            let count = handles.len();
            #[cfg(windows)]
            {
                let engine = rt.block_on(crate::runtime_state::engine()).ok_or("No engine loaded")?;
                let config = rt.block_on(crate::runtime_state::raw_config_json())?;
                if let Err(error) = crate::tun::windows::sync(engine, &config) {
                    *LISTENER_TASKS.lock().unwrap() = handles;
                    stop_listener_tasks();
                    return Err(error);
                }
            }
            if count == 0 {
                // A config that asks for ports but bound none leaves the
                // system proxy pointing at a dead port. Report failure so the
                // App knows not to rely on it.
                crate::jni::emit_log_event(
                    "[rust-core] startListener: no inbound port could be bound",
                );
                #[cfg(windows)]
                if crate::tun::windows::active() { return Ok(true); }
                return Ok(false);
            }
            *LISTENER_TASKS.lock().unwrap() = handles;
            crate::jni::emit_log_event(&format!(
                "[rust-core] startListener: {} inbound(s) opened",
                count
            ));
            Ok(true)
        }
        Err(e) => {
            crate::jni::emit_log_event(&format!("[rust-core] startListener deferred: {}", e));
            Ok(false)
        }
    }
}

fn stop_listener_tasks() {
    let tasks: Vec<_> = LISTENER_TASKS.lock().unwrap().drain(..).collect();
    for task in &tasks {
        task.abort();
    }
    #[cfg(windows)]
    if let Some(rt) = crate::jni::tokio_runtime() {
        rt.block_on(async move {
            for task in tasks {
                let _ = task.await;
            }
        });
    }
}

/// Tear down every background worker on shutdown / VPN stop. Previously
/// `shutdown` only flipped a flag, so long-lived connections kept flowing
/// through the old engine and the route watch kept emitting events.
pub(crate) fn shutdown_runtime() {
    {
        let _guard = LISTENER_LOCK.lock().unwrap();
        stop_listener_tasks();
        #[cfg(windows)]
        crate::tun::windows::stop();
    }
    stop_route_watch();
    stop_rcx_watch();
    crate::jni::stop_tun();
    // Close established connections and wake anything waiting on the old
    // engine's close signal.
    let future = async {
        if let Some(engine) = crate::runtime_state::engine().await {
            engine.close_connections().await;
        }
    };
    let _ = block_on(future);
}

fn handle_stop_listener(call: &MethodCall) -> Vec<u8> {
    LISTENER_WANTED.store(false, Ordering::Relaxed);
    {
        let _guard = LISTENER_LOCK.lock().unwrap();
        stop_listener_tasks();
        #[cfg(windows)]
        crate::tun::windows::stop();
    }
    // Accept loops are aborted above, but established per-connection tasks
    // are detached; close them explicitly so they stop using the old engine.
    let future = async {
        if let Some(engine) = crate::runtime_state::engine().await {
            engine.close_connections().await;
        }
    };
    let _ = block_on(future);
    ok(&call.id, Value::Bool(true))
}

fn block_on<F: std::future::Future + Send + 'static>(future: F) -> Result<F::Output, String>
where
    F::Output: Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string());
        match rt {
            Ok(rt) => {
                let out = rt.block_on(future);
                let _ = tx.send(Ok(out));
            }
            Err(e) => {
                let _ = tx.send(Err(e));
            }
        }
    });
    rx.recv().map_err(|_| "setup task failed".to_string())?
}

/// Read the argument as a file path first (the App writes subscription data to
/// a temp file and passes its path), falling back to treating it as inline YAML
/// content for compatibility with callers that pass the text directly.
fn read_config_text(arg: &str) -> String {
    if !arg.is_empty() && std::path::Path::new(arg).is_absolute() {
        if let Ok(bytes) = std::fs::read(arg) {
            return String::from_utf8_lossy(&bytes).into_owned();
        }
    }
    arg.to_string()
}

fn handle_validate_config(call: &MethodCall) -> Vec<u8> {
    let arg = call.arguments.as_str().unwrap_or("");
    let text = read_config_text(arg);
    // A subscription may be a share-link list rather than a YAML config. Accept
    // plain http/https/ss/etc. lines as valid (the App will convert them next).
    let trimmed = text.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://")
        || trimmed.starts_with("ss://") || trimmed.starts_with("ssr://")
        || trimmed.starts_with("vmess://") || trimmed.starts_with("vless://")
        || trimmed.starts_with("trojan://") {
        return ok(&call.id, Value::String(String::new()));
    }
    match crate::config::Config::from_str(&text) {
        Ok(_) => ok(&call.id, Value::String(String::new())),
        Err(e) => ok(&call.id, Value::String(e.to_string())),
    }
}

/// Decrypt an age-encrypted config file and return the plaintext, mirroring
/// Go's `handleDecryptConfig` (filippo.io/age `DecryptBytes`). The App sends
/// `{"path": ..., "age-secret-key": "AGE-SECRET-KEY-1..."}`.
fn handle_decrypt_config(call: &MethodCall) -> Vec<u8> {
    let Some(path) = call.arguments.get("path").and_then(|v| v.as_str()) else {
        return err(&call.id, "invalid_arguments", "decryptConfig needs a path");
    };
    let Some(key) = call
        .arguments
        .get("age-secret-key")
        .and_then(|v| v.as_str())
    else {
        return err(
            &call.id,
            "invalid_arguments",
            "decryptConfig needs an age secret key",
        );
    };
    let buf = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return err(
                &call.id,
                "invalid_arguments",
                format!("cannot read {}: {}", path, e),
            );
        }
    };
    let identity: age::x25519::Identity = match key.parse() {
        Ok(id) => id,
        Err(_) => {
            return err(
                &call.id,
                "invalid_arguments",
                "not a valid age secret key",
            );
        }
    };
    match age::decrypt(&identity, &buf) {
        Ok(plain) => match String::from_utf8(plain) {
            Ok(text) => ok(&call.id, Value::String(text)),
            Err(_) => err(
                &call.id,
                "decrypt_failed",
                "decrypted config is not valid UTF-8",
            ),
        },
        Err(e) => err(
            &call.id,
            "decrypt_failed",
            format!("age decrypt failed: {}", e),
        ),
    }
}

pub fn is_init() -> bool {
    IS_INIT.load(Ordering::Relaxed)
}

pub fn sequence() -> u64 {
    SEQ.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(data: Vec<u8>) -> Value {
        serde_json::from_slice(&data).unwrap()
    }

    #[test]
    fn memory_stats_reports_real_rss() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let r = response(invoke(br#"{"method":"getMemoryStats"}"#));
        let rss = r["result"]["rss"].as_u64().unwrap_or(0);
        let heap = r["result"]["heapInuse"].as_u64().unwrap_or(0);
        assert!(rss > 0, "process RSS should be readable");
        assert!(heap > 0, "core heap estimate should be readable");
        assert!(heap <= rss, "core heap must not exceed total RSS");
    }

    #[test]
    fn core_version_is_branded_skyward_rust() {
        let r = response(invoke(br#"{"method":"coreVersion"}"#));
        let v = r["result"].as_str().unwrap();
        assert!(v.starts_with("Skyward Core (Rust) v"), "{v}");
        assert!(!v.contains("clash.meta/"), "uaFor adds that prefix: {v}");
        assert!(r["error"].is_null());
    }

    #[test]
    fn route_version_advances_only_when_picks_move() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        *ROUTE_REPORTED.lock().unwrap() = None;
        let mut a = serde_json::Map::new();
        a.insert("g".to_string(), Value::String("a".to_string()));
        let mut b = serde_json::Map::new();
        b.insert("g".to_string(), Value::String("b".to_string()));
        let v1 = reported_version(&a);
        assert_eq!(reported_version(&a), v1, "unchanged picks must keep their version");
        let v2 = reported_version(&b);
        assert!(v2 > v1, "a moved pick must move the version forward");
        assert_eq!(reported_version(&b), v2);
        *ROUTE_REPORTED.lock().unwrap() = None;
    }

    #[test]
    fn init_then_get_is_init() {
        let r = response(invoke(br#"{"id":"1","method":"initClash","arguments":{"home-dir":"/tmp/x","version":1}}"#));
        assert_eq!(r["id"], "1");
        assert_eq!(r["result"], true);
        let r = response(invoke(br#"{"method":"getIsInit"}"#));
        assert_eq!(r["result"], true);
    }

    #[test]
    fn decrypt_config_round_trips_age_ciphertext() {
        use age::secrecy::ExposeSecret;
        let identity = age::x25519::Identity::generate();
        let secret = identity.to_string().expose_secret().to_string();
        let plaintext = "port: 7890\nmode: rule\n";
        let ciphertext = age::encrypt(&identity.to_public(), plaintext.as_bytes()).unwrap();
        let path = std::env::temp_dir().join("skyward-test-decrypt-config.age");
        std::fs::write(&path, &ciphertext).unwrap();
        let input = serde_json::json!({
            "id": "dec",
            "method": "decryptConfig",
            "arguments": {"path": path.to_string_lossy(), "age-secret-key": secret},
        });
        let r = response(invoke(input.to_string().as_bytes()));
        assert!(r["error"].is_null(), "decryptConfig error: {:?}", r["error"]);
        assert_eq!(r["result"].as_str().unwrap(), plaintext);
        // A wrong key must fail honestly, not return garbage.
        let other = age::x25519::Identity::generate();
        let other_secret = other.to_string().expose_secret().to_string();
        let input = serde_json::json!({
            "id": "dec2",
            "method": "decryptConfig",
            "arguments": {"path": path.to_string_lossy(), "age-secret-key": other_secret},
        });
        let r = response(invoke(input.to_string().as_bytes()));
        assert!(r["error"].is_object(), "wrong key should fail: {:?}", r);
        assert_eq!(r["error"]["code"], "decrypt_failed");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rcx_methods_respond_not_unimplemented() {
        // `rcx_error` is an implemented method failing honestly (unknown
        // group / no engine in this test process); only `not_implemented`
        // means the method is missing.
        for method in [
            "rcxStatus", "rcxSetPolicy", "rcxHints", "rcxExplain",
            "rcxJournal", "rcxAction", "rcxProfiles", "rcxStudio",
        ] {
            let input = format!(r#"{{"id":"x","method":"{}"}}"#, method);
            let r = response(invoke(input.as_bytes()));
            assert_ne!(
                r["error"]["code"].as_str().unwrap_or(""),
                "not_implemented",
                "{} should be implemented: {:?}", method, r["error"]
            );
        }
        // A manual action on a group this test process has no engine for
        // fails honestly with rcx_error instead of returning a fake
        // decision (the exact message depends on whether the setupConfig
        // test already installed a default engine).
        let r = response(invoke(
            br#"{"method":"rcxAction","arguments":{"group":"Proxy","action":"change","node":"n1"}}"#,
        ));
        assert_eq!(r["error"]["code"], "rcx_error");
        assert!(
            r["error"]["message"] == "routing engine is not initialized"
                || r["error"]["message"] == "not a smart group",
            "unexpected rcxAction error: {:?}",
            r["error"]
        );
    }

    #[test]
    fn rcx_profiles_ship_builtin_scenarios() {
        // The App's "use scenario" toggle is disabled unless the library has
        // at least one scenario entry; Go ships these built-ins, so must we.
        let r = response(invoke(br#"{"method":"rcxProfiles"}"#));
        let items = r["result"].as_array().unwrap();
        assert!(items.len() >= 10, "builtin library too small: {}", items.len());
        let scenarios: Vec<_> = items.iter()
            .filter(|p| p["kind"].as_str() == Some("scenario"))
            .collect();
        assert!(!scenarios.is_empty(), "no builtin scenarios -> toggle disabled");
        assert!(scenarios.iter().any(|p| p["id"] == "builtin/every-group"));
        let simple = items.iter().find(|p| p["id"] == "builtin/simple").unwrap();
        // The App localizes titles through l10n[locale][englishText]; without
        // these maps every built-in entry renders in English.
        let zh = simple["l10n"]["zh-CN"].as_object().unwrap();
        assert!(!zh.is_empty(), "builtin profile has no Chinese translations");
        assert!(zh.keys().any(|k| k == "Simple"));
    }

    #[test]
    fn get_traffic_history_is_implemented() {
        // Android forces the native-history path; a missing method leaves the
        // statistics page permanently empty.
        let r = response(invoke(br#"{"method":"getTrafficHistory","arguments":0}"#));
        assert!(r["error"].is_null(), "getTrafficHistory error: {:?}", r["error"]);
        assert!(r["result"].is_object());
        assert!(r["result"]["rows"].is_array());
        assert!(r["result"]["revision"].is_number());
    }

    #[tokio::test]
    async fn strategy_studio_returns_preview_levels() {
        // A strategy editor lint must return per-level member names, not the
        // empty result the stub used to return.
        let source = "version: 1\nlevels:\n  - match: {name-contains: US}\n    pick: latency\n";
        rcx::set_layer(json!({ "strategies": { "Proxy": source } }));
        let result = rcx::studio(json!({
            "op": "lint",
            "kind": "strategy",
            "group": "Proxy",
            "text": source,
            "localGroup": { "members": ["US 01", "HK 02", "DIRECT"] },
        }))
        .await;
        let levels = result["strategyLevels"]
            .as_array()
            .expect("strategyLevels must be a list");
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0][0], "US 01");
        assert!(result["errors"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn studio_lint_validates_and_reports_info_and_warnings() {
        // An invalid level is a parse/validate error with a path, not a
        // bare YAML message.
        let r = response(invoke(
            br#"{"method":"rcxStudio","arguments":{"op":"lint","text":"rcx: 1\nlevel: fancy\n"}}"#,
        ));
        let errors = r["result"]["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["path"], "level");
        assert!(errors[0]["message"].as_str().unwrap().contains("not simple or advanced"));

        // A valid profile comes back with info (extends/error/consent),
        // endpoints and usage warnings.
        let r = response(invoke(
            br#"{"method":"rcxStudio","arguments":{"op":"lint","text":"rcx: 1\ntitle: T\ntags:\n  fast: 'country = US'\nchecks:\n  alive:\n    http: https://example.com\n"}}"#,
        ));
        assert!(r["result"]["errors"].as_array().unwrap().is_empty());
        let info = &r["result"]["info"];
        assert_eq!(info["id"], "user/draft");
        assert_eq!(info["source"], "user");
        assert_eq!(info["error"], "");
        assert!(info["consent"].as_array().unwrap().is_empty());
        let endpoints = r["result"]["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0]["host"], "example.com");
        let warnings = r["result"]["warnings"].as_array().unwrap();
        assert!(warnings.iter().any(|w| w["code"] == "tag.unused"));
        assert!(warnings.iter().any(|w| w["code"] == "check.unused"));
    }

    #[tokio::test]
    async fn profiles_carry_extends_error_and_consent() {
        let r = response(invoke(br#"{"method":"rcxProfiles"}"#));
        let items = r["result"].as_array().unwrap();
        let from_list = items
            .iter()
            .find(|i| i["id"] == "builtin/from-list")
            .expect("from-list must be listed");
        assert_eq!(from_list["extends"], "builtin/simple");
        assert_eq!(from_list["error"], "");
        assert!(from_list["consent"].as_array().unwrap().is_empty());
        assert_eq!(from_list["source"], "builtin");
    }

    #[tokio::test]
    async fn studio_lint_returns_a_profile_for_the_editor() {
        let r = response(invoke(
            br#"{"method":"rcxStudio","arguments":{"op":"lint","text":"rcx: 1\ntitle: My profile\nlevel: simple\nprefer:\n  - { label: Working, when: not dead }\n"}}"#,
        ));
        assert!(r["error"].is_null());
        let profile = &r["result"]["profile"];
        assert!(profile.is_object(), "editor needs a profile object: {:?}", r);
        assert_eq!(profile["title"], "My profile");
        assert!(profile["pool"].is_object());
        assert!(profile["prefer"].is_array());
        assert_eq!(profile["level"], "simple");
    }

    #[tokio::test]
    async fn status_marks_strategy_support_and_uses_numeric_member_count() {
        let status = rcx::status().await;
        assert_eq!(status["strategySupport"], true);
        assert!(status["strategies"].is_object());
        for group in status["groups"].as_array().unwrap() {
            assert!(
                group["members"].is_number(),
                "RcxGroupStatus.members must be a count, got {:?}",
                group["members"]
            );
        }
    }

    #[test]
    fn unknown_method_is_not_implemented() {
        let r = response(invoke(br#"{"id":"x","method":"doesNotExist"}"#));
        assert_eq!(r["error"]["code"], "not_implemented");
        assert!(r["error"]["message"].as_str().unwrap().contains("doesNotExist"));
    }

    #[test]
    fn validate_config_ok_and_error() {
        let r = response(invoke(br#"{"method":"validateConfig","arguments":"mode: rule\nrules:\n  - MATCH,DIRECT\n"}"#));
        assert_eq!(r["result"], "");
        let r = response(invoke(br#"{"method":"validateConfig","arguments":"mode: bogus"}"#));
        assert!(r["result"].as_str().unwrap().contains("invalid mode"));
    }

    #[test]
    fn validate_config_accepts_file_path() {
        // Reproduces the real-device bug: the App passes a temp file path.
        let dir = std::env::temp_dir().join(format!("skyward-val-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("sub.yaml");
        std::fs::write(&file, "mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let payload = serde_json::json!({"method": "validateConfig", "arguments": file.to_string_lossy()}).to_string();
        let r = response(invoke(payload.as_bytes()));
        assert_eq!(r["result"], "", "path-based validateConfig must read the file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_config_accepts_share_link_file() {
        let dir = std::env::temp_dir().join(format!("skyward-share-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("sub.txt");
        std::fs::write(&file, "ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388#node\n").unwrap();
        let payload = serde_json::json!({"method": "validateConfig", "arguments": file.to_string_lossy()}).to_string();
        let r = response(invoke(payload.as_bytes()));
        assert_eq!(r["result"], "");
        let payload = serde_json::json!({"method": "convertProxies", "arguments": file.to_string_lossy()}).to_string();
        let r = response(invoke(payload.as_bytes()));
        assert_eq!(r["result"][0]["type"], "ss");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_call_is_reported() {
        let r = response(invoke(b"not json"));
        assert_eq!(r["error"]["code"], "invalid_arguments");
    }

    #[test]
    fn setup_config_without_path_succeeds() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let r = response(invoke(br#"{"method":"setupConfig","arguments":{}}"#));
        assert_eq!(r["error"], Value::Null);
        assert_eq!(r["result"], "");
    }

    #[test]
    fn quick_setup_keeps_profile_groups() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let _ = block_on(crate::runtime_state::apply_config(
            crate::config::Config::from_str(
                "proxies:\n  - {name: n1, type: direct}\nproxy-groups:\n  - {name: g1, type: select, proxies: [n1, DIRECT]}\n",
            ).unwrap(),
            std::path::PathBuf::from("c.yaml"),
            std::path::PathBuf::from("."),
        ));
        let payload = serde_json::json!({
            "method": "quickSetup",
            "arguments": {"selected-map": {"g1": "n1"}}
        }).to_string();
        let r = response(invoke(payload.as_bytes()));
        assert_eq!(r["error"], Value::Null);
        let r = response(invoke(br#"{"method":"getProxies"}"#));
        assert!(r["result"]["proxies"]["g1"]["all"].as_array().is_some());
        assert_eq!(r["result"]["proxies"]["g1"]["now"], "n1");
    }

    #[test]
    fn get_proxies_returns_all_and_views() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        // Ensure an engine exists from a config with a group. One group is
        // hidden, like the script's auto-test groups, so getProxies must pass
        // that flag through instead of marking every group visible.
        let _ = block_on(crate::runtime_state::apply_config(
            crate::config::Config::from_str(
                "proxies:\n  - {name: n1, type: direct}\nproxy-groups:\n  - {name: g1, type: select, proxies: [n1, DIRECT]}\n  - {name: hidden-auto, type: url-test, proxies: [n1], hidden: true, url: https://example.com}\n",
            ).unwrap(),
            std::path::PathBuf::from("c.yaml"),
            std::path::PathBuf::from("."),
        ));
        let r = response(invoke(br#"{"method":"getProxies"}"#));
        assert!(r["result"]["all"].as_array().unwrap().iter().any(|n| n == "g1"));
        assert!(r["result"]["proxies"]["g1"]["all"].as_array().is_some());
        assert_eq!(r["result"]["proxies"]["g1"]["now"], "n1");
        // App's GroupType matches PascalCase names.
        assert_eq!(r["result"]["proxies"]["g1"]["type"], "Selector");
        // The App hides groups whose `hidden` is not exactly false; the
        // built-in GLOBAL is hidden, matching the Go kernel.
        assert_eq!(r["result"]["proxies"]["g1"]["hidden"], false);
        assert_eq!(r["result"]["proxies"]["GLOBAL"]["hidden"], true);
        assert_eq!(r["result"]["proxies"]["hidden-auto"]["hidden"], true);
    }

    #[test]
    fn change_proxy_updates_selection() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        // Set up an engine with a group first (tests share global state).
        let _ = block_on(crate::runtime_state::apply_config(
            crate::config::Config::from_str(
                "proxies:\n  - {name: n1, type: direct}\nproxy-groups:\n  - {name: g1, type: select, proxies: [n1, DIRECT]}\n",
            ).unwrap(),
            std::path::PathBuf::from("c.yaml"),
            std::path::PathBuf::from("."),
        ));
        let payload = serde_json::json!({
            "method": "changeProxy",
            "arguments": {"group-name": "g1", "proxy-name": "DIRECT"}
        }).to_string();
        let r = response(invoke(payload.as_bytes()));
        assert_eq!(r["result"]["changed"], true);
    }

    #[test]
    fn log_and_route_methods() {
        let r = response(invoke(br#"{"method":"startLog"}"#));
        assert_eq!(r["result"], true);
        let r = response(invoke(br#"{"method":"watchRoute"}"#));
        assert!(r["result"].get("picks").is_some());
        assert!(r["result"].get("core-epoch").is_some());
        let r = response(invoke(br#"{"method":"stopLog"}"#));
        assert_eq!(r["result"], true);
    }

    #[test]
    fn provider_update_is_acknowledged() {
        let r = response(invoke(br#"{"method":"updateExternalProvider","arguments":"p1"}"#));
        assert_eq!(r["result"], "");
    }

    #[test]
    fn memory_stats_has_all_fields() {
        let r = response(invoke(br#"{"method":"getMemoryStats"}"#));
        assert!(r["result"].get("rss").is_some());
        assert!(r["result"].get("heapInuse").is_some());
        assert!(r["result"].get("deviceTotal").is_some());
    }

    #[test]
    fn validate_proxies_reports_errors() {
        let payload = serde_json::json!({
            "method": "validateProxies",
            "arguments": [
                {"type": "ss", "name": "ok", "server": "x", "port": 1, "cipher": "aes-256-gcm", "password": "p"},
                {"type": "bogus", "name": "bad"},
                {"type": "ss"}
            ]
        }).to_string();
        let r = response(invoke(payload.as_bytes()));
        let arr = r["result"].as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[0], "");
        assert!(arr[1].as_str().unwrap().contains("bogus"));
        assert!(arr[2].as_str().unwrap().contains("name"));
    }

    #[test]
    fn get_config_and_profile_outbounds() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("skyward-cfg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("c.yaml");
        std::fs::write(&file, "proxies:\n  - {name: n1, type: ss, server: x, port: 1, cipher: aes-256-gcm, password: p}\nproxy-groups:\n  - {name: g1, type: select, proxies: [n1]}\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let path = file.to_string_lossy().to_string();

        let payload = serde_json::json!({"method": "getConfig", "arguments": path}).to_string();
        let r = response(invoke(payload.as_bytes()));
        assert_eq!(r["error"], Value::Null);
        assert!(r["result"]["proxies"].is_array());

        let payload = serde_json::json!({"method": "getProfileOutbounds", "arguments": path}).to_string();
        let r = response(invoke(payload.as_bytes()));
        assert_eq!(r["result"]["proxies"][0]["name"], "n1");
        assert_eq!(r["result"]["proxy-groups"][0]["name"], "g1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_external_providers_returns_array() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let r = response(invoke(br#"{"method":"getExternalProviders"}"#));
        assert!(r["result"].is_array());
    }

    #[test]
    fn get_connections_returns_snapshot_shape() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let r = response(invoke(br#"{"method":"getConnections"}"#));
        assert!(r["result"]["connections"].is_array());
        assert!(r["result"].get("uploadTotal").is_some());
        assert!(r["result"].get("downloadTotal").is_some());
    }

    #[test]
    fn setup_config_from_file() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("skyward-setup-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("config.yaml");
        std::fs::write(&file, "mode: direct\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let payload = serde_json::json!({
            "method": "setupConfig",
            "arguments": { "base": { "path": file.to_string_lossy() } }
        })
        .to_string();
        let r = response(invoke(payload.as_bytes()));
        assert_eq!(r["result"], "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn android_quick_setup_requires_saved_config_and_returns_plain_message() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("skyward-quick-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let init = json!({"home-dir": dir}).to_string();
        assert!(!android_quick_setup(&init, "null").is_empty());
        assert!(!android_quick_setup(&init, "{}").is_empty());
        let file = dir.join("config.yaml");
        std::fs::write(&file, "mode: global\nrules:\n  - MATCH,REJECT\n").unwrap();
        assert_eq!(android_quick_setup(&init, "{}"), "");
        assert_eq!(block_on(crate::runtime_state::config_path()).unwrap(), Some(file));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
