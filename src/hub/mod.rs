//! HTTP REST controller, exposing a subset of mihomo's external controller API.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Method, Request, Response, Server, StatusCode};

pub mod websocket;

use crate::common::VERSION;
use crate::AppState;

pub async fn serve(addr: &str, state: Arc<AppState>) -> anyhow::Result<()> {
    let normalized = if let Some(rest) = addr.strip_prefix(':') {
        format!("127.0.0.1:{}", rest)
    } else {
        addr.to_string()
    };
    let socket: SocketAddr = normalized.parse()?;

    let make_service = make_service_fn(move |_| {
        let state = state.clone();
        async move {
            Ok::<_, Infallible>(service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(route(req, state).await) }
            }))
        }
    });

    Server::bind(&socket).serve(make_service).await?;
    Ok(())
}

async fn route(req: Request<Body>, state: Arc<AppState>) -> Response<Body> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let query = req.uri().query().map(str::to_string);
    let secret = crate::live_engine(&state).await.config.secret.clone();

    if path != "/" && !authorized(&req, &secret, query.as_deref()) {
        return json(StatusCode::UNAUTHORIZED, serde_json::json!({ "error": "unauthorized" }));
    }

    // WebSocket upgrade must be handled before consuming the body.
    if path == "/traffic" && is_websocket_upgrade(&req) {
        let key = req.headers().get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let upgrade = hyper::upgrade::on(req);
        let traffic = crate::live_engine(&state).await.traffic.clone();
        tokio::spawn(async move {
            match upgrade.await {
                Ok(upgraded) => stream_traffic(upgraded, traffic).await,
                Err(e) => tracing::debug!("traffic ws upgrade failed: {}", e),
            }
        });
        return Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("upgrade", "websocket")
            .header("connection", "Upgrade")
            .header("sec-websocket-accept", ws_accept(&key))
            .body(Body::empty())
            .unwrap();
    }

    if is_websocket_upgrade(&req) {
        return json(StatusCode::NOT_FOUND, serde_json::json!({ "error": "not found" }));
    }

    let (_, body) = req.into_parts();
    let body_bytes = hyper::body::to_bytes(body).await.unwrap_or_default();

    match (method, path.as_str()) {
        (Method::GET, "/") => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .body(Body::from("<h1>skyward-core (rust)</h1><p>REST controller is running.</p>"))
            .unwrap(),

        (Method::GET, "/version") => {
            let mode = crate::live_engine(&state).await.mode.read().await.clone();
            json(StatusCode::OK, serde_json::json!({
                "version": VERSION,
                "core": "skyward-core-rust",
                "mode": mode,
            }))
        }

        (Method::GET, "/configs") => {
            let engine = crate::live_engine(&state).await;
            let tun = engine.config.tun.as_ref().map(|tun| tun.enable).unwrap_or(false);
            json(StatusCode::OK, serde_json::json!({
                "mode": engine.mode.read().await.clone(),
                "allow_lan": engine.config.allow_lan,
                "port": engine.config.port,
                "socks_port": engine.config.socks_port,
                "mixed_port": engine.config.mixed_port,
                "rules": engine.rules.rules.len(),
                "proxies": engine.outbounds.outbounds.len(),
                "groups": engine.outbounds.groups.len(),
                "tun": { "enable": tun },
            }))
        }

        (Method::GET, "/proxies") => {
            let engine = crate::live_engine(&state).await;
            json(StatusCode::OK, serde_json::json!(engine.outbounds.snapshot()))
        }

        (Method::GET, "/providers/proxies") => {
            let engine = crate::live_engine(&state).await;
            json(StatusCode::OK, serde_json::json!(engine.proxy_providers.snapshot()))
        }

        (Method::GET, "/providers/rule") => {
            let engine = crate::live_engine(&state).await;
            json(StatusCode::OK, serde_json::json!(engine.providers.snapshot()))
        }

        (Method::GET, "/rules") => {
            let engine = crate::live_engine(&state).await;
            let rules: Vec<serde_json::Value> = engine
                .rules
                .rules
                .iter()
                .map(|rule| {
                    let fields = rule_fields(&rule.raw);
                    serde_json::json!({
                        "type": fields.0,
                        "payload": fields.1,
                        "proxy": fields.2,
                    })
                })
                .collect();
            json(StatusCode::OK, serde_json::json!(rules))
        }

        (Method::GET, "/traffic") => {
            let snap = crate::live_engine(&state).await.traffic.snapshot();
            json(StatusCode::OK, serde_json::json!({ "up": snap.up, "down": snap.down }))
        }

        (Method::GET, "/connections") => {
            let snapshot = crate::live_engine(&state).await.connections.snapshot_json().await;
            json(StatusCode::OK, snapshot)
        }

        (Method::DELETE, "/connections") => {
            json(StatusCode::OK, serde_json::json!({ "status": "ok" }))
        }

        (Method::DELETE, p) if p.starts_with("/connections/") && p.len() > 13 => {
            let id = percent_decode(&p["/connections/".len()..]);
            let engine = crate::live_engine(&state).await;
            if engine.connections.close(&id).await {
                json(StatusCode::OK, serde_json::json!({ "status": "ok" }))
            } else {
                json(StatusCode::NOT_FOUND, serde_json::json!({ "error": "unknown connection" }))
            }
        }

        (Method::PUT, "/configs") => {
            // Reload the engine that is actually serving traffic. Reloading
            // only the listener snapshot (the old `state.reload()`) left
            // TUN and the proxy handlers on the previous config while the
            // REST surface reported the new one. On the CLI/FFI path there
            // is no global engine, so the snapshot reload stays correct.
            let result = if crate::runtime_state::engine().await.is_some() {
                let path = state.config_path.read().await.clone();
                let reloaded =
                    crate::runtime_state::apply_config_from_path(&path.to_string_lossy(), false).await;
                if reloaded.is_ok() {
                    // Reopen on a fresh thread, not inline: this handler runs
                    // on the JNI runtime, and the reopen block_ons on that
                    // same runtime (nested block_on panics).
                    let _ = std::thread::spawn(
                        crate::mobile::maybe_open_deferred_listeners,
                    );
                }
                reloaded
            } else {
                state.reload().await.map_err(|e| e.to_string())
            };
            match result {
                Ok(()) => json(StatusCode::OK, serde_json::json!({ "status": "ok" })),
                Err(e) => json(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e.to_string() })),
            }
        }

        (Method::PUT, "/mode") => {
            let name = query_param(query.as_deref(), "name")
                .or_else(|| body_field(&body_bytes, "mode"))
                .unwrap_or_default();
            if !["rule", "direct", "global"].contains(&name.as_str()) {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "invalid mode" }));
            }
            let engine = crate::live_engine(&state).await;
            *engine.mode.write().await = name.clone();
            json(StatusCode::OK, serde_json::json!({ "mode": name }))
        }

        (Method::PUT, p) if p.starts_with("/proxies/") => {
            // Group and member names reach this route percent-encoded (mihomo
            // clients encode the path), and subscriptions are full of Chinese
            // names, so decode both before looking them up.
            let group = percent_decode(p.trim_start_matches("/proxies/"));
            let member = query_param(query.as_deref(), "name")
                .map(|name| percent_decode(&name))
                .or_else(|| body_field(&body_bytes, "name"))
                .unwrap_or_default();
            let engine = crate::live_engine(&state).await;
            if engine.outbounds.set_selection(&group, &member) {
                json(StatusCode::OK, serde_json::json!({ "status": "ok" }))
            } else {
                json(StatusCode::NOT_FOUND, serde_json::json!({ "error": "unknown group or member" }))
            }
        }

        (Method::GET, p) if p.starts_with("/proxies/") && p.ends_with("/delay") && p.len() > 15 => {
            let name = percent_decode(&p["/proxies/".len()..p.len() - "/delay".len()]);
            let url = query_param(query.as_deref(), "url")
                .map(|url| percent_decode(&url))
                .filter(|url| !url.is_empty())
                .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
            let timeout = query_param(query.as_deref(), "timeout")
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(5000);
            let engine = crate::live_engine(&state).await;
            match crate::mobile::measure_delay(&engine, &name, &url, timeout).await {
                Some(delay) => json(StatusCode::OK, serde_json::json!({ "delay": delay })),
                None => json(
                    StatusCode::GATEWAY_TIMEOUT,
                    serde_json::json!({ "message": format!("{} test failed", name) }),
                ),
            }
        }

        (Method::PATCH, "/configs") => {
            let Some(name) = body_field(&body_bytes, "mode") else {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "invalid mode" }));
            };
            if !["rule", "direct", "global"].contains(&name.as_str()) {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "invalid mode" }));
            }
            let engine = crate::live_engine(&state).await;
            *engine.mode.write().await = name.clone();
            json(StatusCode::OK, serde_json::json!({ "mode": name }))
        }

        _ => json(StatusCode::NOT_FOUND, serde_json::json!({ "error": "not found" })),
    }
}

fn authorized(req: &Request<Body>, secret: &str, query: Option<&str>) -> bool {
    if secret.is_empty() {
        return true;
    }
    if query_param(query, "token").as_deref() == Some(secret) {
        return true;
    }
    req.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.strip_prefix("Bearer ").unwrap_or(v) == secret)
        .unwrap_or(false)
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key { Some(v.replace('+', " ")) } else { None }
    })
}

fn body_field(bytes: &[u8], field: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    value.get(field)?.as_str().map(str::to_string)
}

/// mihomo's `/rules` entries are objects; the engine stores the raw
/// `TYPE,payload,proxy` line, so split it back apart for the controller.
fn rule_fields(raw: &str) -> (String, String, String) {
    let mut parts = raw.split(',').map(str::trim);
    let kind = parts.next().unwrap_or_default().to_string();
    let first = parts.next().unwrap_or_default().to_string();
    let second = parts.next().unwrap_or_default().to_string();
    if kind.eq_ignore_ascii_case("match") {
        (kind, String::new(), first)
    } else {
        (kind, first, second)
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                match (high, low) {
                    (Some(high), Some(low)) => {
                        out.push((high * 16 + low) as u8);
                        index += 3;
                    }
                    _ => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn json(status: StatusCode, value: serde_json::Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(value.to_string()))
        .unwrap()
}

fn is_websocket_upgrade(req: &Request<Body>) -> bool {
    req.headers().get("upgrade").and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

fn ws_accept(key: &str) -> String {
    let response = websocket::Websocket::accept(key);
    let text = String::from_utf8_lossy(&response);
    text.lines()
        .find_map(|line| line.strip_prefix("Sec-WebSocket-Accept: "))
        .unwrap_or("")
        .to_string()
}

async fn stream_traffic(upgraded: hyper::upgrade::Upgraded, traffic: crate::common::SharedTraffic) {
    let mut ws = websocket::Websocket::new(upgraded);
    let mut previous = traffic.snapshot();
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
        let current = traffic.snapshot();
        let payload = serde_json::json!({
            "up": current.up.saturating_sub(previous.up),
            "down": current.down.saturating_sub(previous.down),
            "upTotal": current.up,
            "downTotal": current.down,
        });
        if ws.send_text(&payload.to_string()).await.is_err() {
            break;
        }
        // Keep reading so we notice a client close frame.
        match tokio::time::timeout(std::time::Duration::from_millis(100), ws.recv_frame()).await {
            Ok(Ok(None)) | Err(_) => {}
            Ok(Ok(Some(_))) => {}
            Ok(Err(error)) => {
                tracing::debug!("traffic websocket frame rejected: {}", error);
                break;
            }
        }
        previous = current;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_rule_lines_into_mihomo_fields() {
        assert_eq!(
            rule_fields("DOMAIN-SUFFIX,example.com,PROXY"),
            ("DOMAIN-SUFFIX".to_string(), "example.com".to_string(), "PROXY".to_string())
        );
        assert_eq!(
            rule_fields("MATCH,DIRECT"),
            ("MATCH".to_string(), String::new(), "DIRECT".to_string())
        );
    }

    #[test]
    fn decodes_percent_escapes_in_node_names() {
        assert_eq!(percent_decode("%E9%A6%99%E6%B8%AF+01"), "香港 01");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("bad%zz"), "bad%zz");
    }
}
