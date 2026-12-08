//! Service unlock checks (D10): per-service region and Premium verdicts,
//! ported from Go's `core/service_check.go` + `core/service_rules.go`.
//!
//! The old handler only probed reachability (any 2xx/3xx = available), so
//! the app could never tell Premium from unsupported-region. Each checker
//! now reads the same markers Go reads: a region code out of the page or a
//! trace endpoint, and the service's own "not available in your country"
//! wording. Status strings are part of the app contract (Dart maps each to
//! a localized label) and match Go exactly.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::{block_on, ok, probe_diag, timed, MethodCall, ProbeError};
use crate::common::TargetAddr;
use crate::tunnel::Engine;

const AVAILABLE: &str = "available";
const UNAVAILABLE: &str = "unavailable";
const RESTRICTED: &str = "restricted";
const DISALLOWED_ISP: &str = "disallowed-isp";
const BLOCKED: &str = "blocked";
const UNSUPPORTED_REGION: &str = "unsupported-region";
const ORIGINALS_ONLY: &str = "originals-only";
const COMING_SOON: &str = "coming-soon";
const TIMEOUT: &str = "timeout";
const FAILED: &str = "failed";

const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

// Go's serviceHtmlMaxBody / serviceSmallMaxBody / serviceScanMaxBody.
const HTML_MAX_BODY: i64 = 512 * 1024;
const SMALL_MAX_BODY: i64 = 16 * 1024;
const SCAN_MAX_BODY: i64 = 8 * 1024 * 1024;
const SCAN_CHUNK: usize = 32 * 1024;
const SCAN_OVERLAP: usize = 256;

// A sweep runs a few checks at a time (Go's serviceCheckConcurrency) and
// gets a multiple of the per-request budget in total (serviceSweepBudgetFactor).
const SWEEP_CONCURRENCY: usize = 4;
const SWEEP_BUDGET_FACTOR: u32 = 6;

const DISNEY_AUTH_HEADER: &str = "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84";
const NETFLIX_FAST_URL: &str =
    "https://api.fast.com/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5";

const ALL_SERVICES: [&str; 13] = [
    "google",
    "github",
    "youtube",
    "chatgpt",
    "claude",
    "gemini",
    "netflix",
    "disney-plus",
    "prime-video",
    "spotify",
    "tiktok",
    "discord",
    "bilibili",
];

/// Five bytes per entry, alpha-3 then alpha-2, sorted by alpha-3.
/// Copied from Go's `core/region.go` (public ISO 3166 data).
const ISO3166_PACKED: &str = "ABWAWAFGAFAGOAOAIAAIALAAXALBALANDADAREAEARGARARMAMASMASATAAQATFTFATGAGAUSAUAUTATAZEAZBDIBIBELBEBENBJBESBQBFABFBGDBDBGRBGBHRBHBHSBSBIHBABLMBLBLRBYBLZBZBMUBMBOLBOBRABRBRBBBBRNBNBTNBTBVTBVBWABWCAFCFCANCACCKCCCHECHCHLCLCHNCNCIVCICMRCMCODCDCOGCGCOKCKCOLCOCOMKMCPVCVCRICRCUBCUCUWCWCXRCXCYMKYCYPCYCZECZDEUDEDJIDJDMADMDNKDKDOMDODZADZECUECEGYEGERIERESHEHESPESESTEEETHETFINFIFJIFJFLKFKFRAFRFROFOFSMFMGABGAGBRGBGEOGEGGYGGGHAGHGIBGIGINGNGLPGPGMBGMGNBGWGNQGQGRCGRGRDGDGRLGLGTMGTGUFGFGUMGUGUYGYHKGHKHMDHMHNDHNHRVHRHTIHTHUNHUIDNIDIMNIMINDINIOTIOIRLIEIRNIRIRQIQISLISISRILITAITJAMJMJEYJEJORJOJPNJPKAZKZKENKEKGZKGKHMKHKIRKIKNAKNKORKRKWTKWLAOLALBNLBLBRLRLBYLYLCALCLIELILKALKLSOLSLTULTLUXLULVALVMACMOMAFMFMARMAMCOMCMDAMDMDGMGMDVMVMEXMXMHLMHMKDMKMLIMLMLTMTMMRMMMNEMEMNGMNMNPMPMOZMZMRTMRMSRMSMTQMQMUSMUMWIMWMYSMYMYTYTNAMNANCLNCNERNENFKNFNGANGNICNINIUNUNLDNLNORNONPLNPNRUNRNZLNZOMNOMPAKPKPANPAPCNPNPERPEPHLPHPLWPWPNGPGPOLPLPRIPRPRKKPPRTPTPRYPYPSEPSPYFPFQATQAREUREROURORUSRURWARWSAUSASDNSDSENSNSGPSGSGSGSSHNSHSJMSJSLBSBSLESLSLVSVSMRSMSOMSOSPMPMSRBRSSSDSSSTPSTSURSRSVKSKSVNSISWESESWZSZSXMSXSYCSCSYRSYTCATCTCDTDTGOTGTHATHTJKTJTKLTKTKMTMTLSTLTONTOTTOTTTUNTNTURTRTUVTVTWNTWTZATZUGAUGUKRUAUMIUMURYUYUSAUSUZBUZVATVAVCTVCVENVEVGBVGVIRVIVNMVNVUTVUWLFWFWSMWSYEMYEZAFZAZMBZMZWEZW";

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// One checker's verdict. `status` is empty until a rule judges it (Go's
/// `answered`); the sweep stamps name/checked-at/epoch/version around it.
#[derive(Debug, Default)]
struct ServiceCheckItem {
    name: String,
    status: String,
    region: String,
    delay: i64,
}

pub struct ProbeResult {
    url: String,
    status_code: u16,
    body: String,
    delay_ms: i64,
    error: Option<ProbeError>,
    location: Option<String>,
}

impl ProbeResult {
    fn failed(error: ProbeError) -> Self {
        ProbeResult {
            url: String::new(),
            status_code: 0,
            body: String::new(),
            delay_ms: 0,
            error: Some(error),
            location: None,
        }
    }
}

pub struct ProbeRequest {
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    max_body: i64,
    no_redirect: bool,
    until: Option<Box<dyn Fn(&str) -> bool + Send + Sync>>,
}

impl ProbeRequest {
    fn get(url: &str, max_body: i64) -> Self {
        ProbeRequest {
            method: "GET",
            url: url.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            max_body,
            no_redirect: false,
            until: None,
        }
    }
}

/// The probe environment: the live engine, the proxy to pin the dial to
/// (empty = route like any inbound connection), and the per-request timeout.
pub struct ProbeEnv {
    engine: Arc<Engine>,
    proxy_name: String,
    timeout: Duration,
}

impl ProbeEnv {
    pub(crate) fn new(engine: Arc<Engine>, proxy_name: String, timeout: Duration) -> Self {
        ProbeEnv {
            engine,
            proxy_name,
            timeout,
        }
    }

    pub(crate) async fn get(&self, url: &str, max_body: i64) -> ProbeResult {
        self.send(ProbeRequest::get(url, max_body)).await
    }

    pub(crate) async fn get_response(&self, url: &str, max_body: i64) -> Result<(u16, String, i64), String> {
        match self.get(url, max_body).await {
            ProbeResult {
                error: None,
                status_code,
                body,
                delay_ms,
                ..
            } => Ok((status_code, body, delay_ms)),
            ProbeResult { error: Some(error), .. } => Err(error.to_string()),
        }
    }

    /// HEAD with redirects disabled: the status + delay of one hop.
    /// Used by the RCX prober's latency and HTTP reachability checks.
    pub(crate) async fn head_status(&self, url: &str) -> Result<(u16, i64), ()> {
        let req = ProbeRequest {
            method: "HEAD",
            url: url.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            max_body: 0,
            no_redirect: true,
            until: None,
        };
        match self.send(req).await {
            ProbeResult {
                error: None,
                status_code,
                delay_ms,
                ..
            } => Ok((status_code, delay_ms)),
            _ => Err(()),
        }
    }

    /// GET with redirects followed, body capped: the response body +
    /// delay. Used by the RCX prober's latency and exit-country checks.
    pub(crate) async fn get_body(&self, url: &str, max_body: i64) -> Result<(String, i64), ()> {
        match self.get(url, max_body).await {
            ProbeResult {
                error: None,
                body,
                delay_ms,
                ..
            } => Ok((body, delay_ms)),
            _ => Err(()),
        }
    }

    async fn scan(
        &self,
        url: &str,
        until: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> ProbeResult {
        let mut req = ProbeRequest::get(url, SCAN_MAX_BODY);
        req.until = Some(Box::new(until));
        self.send(req).await
    }

    async fn send(&self, req: ProbeRequest) -> ProbeResult {
        let mut url = req.url.clone();
        let mut method = req.method;
        let mut body = req.body.clone();
        let mut headers = req.headers.clone();
        let mut redirects = 0;
        loop {
            match self
                .fetch_once(&url, method, &headers, &body, self.timeout, req.max_body, req.no_redirect, &req.until)
                .await
            {
                Fetch::Done(result) => return result,
                Fetch::Redirect(next_url, next_method, next_body, next_headers) => {
                    if redirects >= 10 {
                        return ProbeResult::failed(ProbeError::Other("too many redirects".into()));
                    }
                    redirects += 1;
                    url = next_url;
                    method = next_method;
                    body = next_body;
                    headers = next_headers;
                }
            }
        }
    }

    async fn fetch_once(
        &self,
        url: &str,
        method: &'static str,
        headers: &[(String, String)],
        body: &[u8],
        timeout: Duration,
        max_body: i64,
        no_redirect: bool,
        until: &Option<Box<dyn Fn(&str) -> bool + Send + Sync>>,
    ) -> Fetch {
        let started = Instant::now();
        let Some(parsed) = parse_url(url) else {
            return Fetch::Done(ProbeResult::failed(ProbeError::Other("invalid probe URL".into())));
        };
        let target = match parsed.host.parse::<std::net::IpAddr>() {
            Ok(ip) => TargetAddr::Ip(ip, parsed.port),
            Err(_) => TargetAddr::Domain(parsed.host.clone(), parsed.port),
        };
        let stream = if self.proxy_name.is_empty() {
            timed(timeout, "dial", self.engine.dial(&target)).await
        } else {
            timed(
                timeout,
                "dial_named",
                self.engine.dial_named(&self.proxy_name, &target),
            )
            .await
        };
        let stream = match stream {
            Ok(s) => s,
            Err(e) => return Fetch::Done(ProbeResult::failed(e)),
        };
        let mut stream = if parsed.use_tls {
            match timed(
                timeout,
                "target_tls",
                crate::adapter::tls::connect_tls_http1(&parsed.host, stream, false),
            )
            .await
            {
                Ok(s) => s,
                Err(e) => return Fetch::Done(ProbeResult::failed(e)),
            }
        } else {
            stream
        };

        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nConnection: close\r\n",
            method, parsed.path, parsed.authority, BROWSER_UA
        );
        for (name, value) in headers {
            request.push_str(&format!("{}: {}\r\n", name, value));
        }
        if !body.is_empty() {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        if let Err(error) = timed(timeout, "request", stream.write_all(request.as_bytes())).await {
            return Fetch::Done(ProbeResult::failed(error));
        }
        if !body.is_empty() {
            if let Err(error) = timed(timeout, "request_body", stream.write_all(body)).await {
                return Fetch::Done(ProbeResult::failed(error));
            }
        }

        // Read the header block (a 512-byte read may over-read into the
        // body, so the surplus stays in `pending` for the body reader).
        let mut pending: Vec<u8> = Vec::new();
        let header_end = loop {
            if let Some(pos) = find_subslice(&pending, b"\r\n\r\n") {
                break pos + 4;
            }
            if pending.len() > 64 * 1024 {
                return Fetch::Done(ProbeResult::failed(ProbeError::Other("read_headers: response too large".into())));
            }
            let mut buf = [0u8; 4096];
            match timed(timeout, "read_headers", stream.read(&mut buf)).await {
                Ok(0) => return Fetch::Done(ProbeResult::failed(ProbeError::Other("read_headers: empty response".into()))),
                Ok(n) => pending.extend_from_slice(&buf[..n]),
                Err(e) => return Fetch::Done(ProbeResult::failed(e)),
            }
        };
        let header_text = String::from_utf8_lossy(&pending[..header_end]).into_owned();
        let mut lines = header_text.lines();
        let status_line = lines.next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let mut header_map: HashMap<String, String> = HashMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                header_map
                    .entry(name.trim().to_ascii_lowercase())
                    .or_insert_with(|| value.trim().to_string());
            }
        }
        let delay_ms = started.elapsed().as_millis() as i64;
        let location = header_map.get("location").cloned();
        pending.drain(..header_end);

        if !no_redirect && matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let next_url = location
                .as_ref()
                .and_then(|loc| resolve_redirect(&parsed, loc));
            if let Some(next_url) = next_url {
                // Go's client turns POST into GET on 301/302/303 and keeps
                // method + body on 307/308.
                let (next_method, next_body, next_headers): (
                    &'static str,
                    Vec<u8>,
                    Vec<(String, String)>,
                ) = if matches!(status_code, 301 | 302 | 303) && method == "POST" {
                    ("GET", Vec::new(), headers.to_vec())
                } else {
                    (method, body.to_vec(), headers.to_vec())
                };
                return Fetch::Redirect(next_url, next_method, next_body, next_headers);
            }
        }

        let body_text = if max_body == 0 {
            String::new()
        } else {
            read_body(&mut stream, &mut pending, &header_map, max_body, until, timeout).await
        };
        Fetch::Done(ProbeResult {
            url: url.to_string(),
            status_code,
            body: body_text,
            delay_ms,
            error: None,
            location,
        })
    }
}

enum Fetch {
    Done(ProbeResult),
    Redirect(String, &'static str, Vec<u8>, Vec<(String, String)>),
}

struct ParsedUrl {
    use_tls: bool,
    host: String,
    port: u16,
    authority: String,
    path: String,
}

fn parse_url(url: &str) -> Option<ParsedUrl> {
    let (scheme, rest) = url.split_once("://")?;
    let use_tls = match scheme {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p)),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(bare) = authority.strip_prefix('[') {
        let (host, rest) = bare.split_once(']')?;
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(if use_tls { 443 } else { 80 });
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h.to_string(), p.parse().ok().unwrap_or(if use_tls { 443 } else { 80 }))
    } else {
        (
            authority.to_string(),
            if use_tls { 443 } else { 80 },
        )
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedUrl {
        use_tls,
        host,
        port,
        authority: authority.to_string(),
        path,
    })
}

/// A followed redirect loses the Location Netflix names its region in, so
/// the caller decides per request (Go's `noRedirect`).
fn resolve_redirect(base: &ParsedUrl, location: &str) -> Option<String> {
    let location = location.trim();
    if location.is_empty() {
        return None;
    }
    if location.starts_with("http://") || location.starts_with("https://") {
        return Some(location.to_string());
    }
    let scheme = if base.use_tls { "https" } else { "http" };
    if let Some(path) = location.strip_prefix('/') {
        return Some(format!("{}://{}/{}", scheme, base.authority, path));
    }
    let dir = match base.path.rfind('/') {
        Some(i) => &base.path[..=i],
        None => "/",
    };
    Some(format!("{}://{}{}{}", scheme, base.authority, dir, location))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// Read the decoded body, up to `max_body` bytes. Chunked transfer-encoding
/// is de-chunked; otherwise Content-Length bounds the read and a missing
/// length reads to close. In scan mode the `until` predicate sees the tail
/// (Go's 256-byte overlap plus the new chunk) and stops the read early.
async fn read_body(
    stream: &mut crate::adapter::BoxedStream,
    pending: &mut Vec<u8>,
    headers: &HashMap<String, String>,
    max_body: i64,
    until: &Option<Box<dyn Fn(&str) -> bool + Send + Sync>>,
    timeout: Duration,
) -> String {
    let cap = max_body.max(0) as usize;
    let chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length: Option<usize> = headers
        .get("content-length")
        .and_then(|v| v.trim().parse().ok());
    let mut out: Vec<u8> = Vec::new();
    let mut tail_checked = 0usize;

    // Fill `pending` until it holds at least `need` bytes or the stream ends.
    async fn fill(
        stream: &mut crate::adapter::BoxedStream,
        pending: &mut Vec<u8>,
        need: usize,
        timeout: Duration,
    ) -> bool {
        while pending.len() < need {
            let mut buf = [0u8; 8192];
            match timed(timeout, "read_body", stream.read(&mut buf)).await {
                Ok(0) => return false,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
                Err(_) => return false,
            }
        }
        true
    }

    // Read one CRLF-terminated line out of `pending`, refilling as needed.
    async fn read_line(
        stream: &mut crate::adapter::BoxedStream,
        pending: &mut Vec<u8>,
        timeout: Duration,
    ) -> Option<Vec<u8>> {
        loop {
            if let Some(pos) = find_subslice(pending, b"\r\n") {
                let line = pending[..pos].to_vec();
                pending.drain(..pos + 2);
                return Some(line);
            }
            if !fill(stream, pending, pending.len() + 1, timeout).await {
                return None;
            }
        }
    }

    let check_until = |out: &[u8], checked: &mut usize| -> bool {
        let Some(pred) = until else {
            return false;
        };
        // The tail Go checks: the newest bytes plus the overlap before them.
        let start = checked.saturating_sub(SCAN_OVERLAP);
        let tail = String::from_utf8_lossy(&out[start..]).into_owned();
        *checked = out.len();
        pred(&tail)
    };

    if chunked {
        loop {
            let Some(line) = read_line(stream, pending, timeout).await else {
                break;
            };
            let size_text = String::from_utf8_lossy(&line);
            let size_text = size_text.split(';').next().unwrap_or("").trim();
            let Ok(size) = usize::from_str_radix(size_text, 16) else {
                break;
            };
            if size == 0 {
                break;
            }
            let mut take = size.min(cap.saturating_sub(out.len()));
            let mut remaining = size;
            while remaining > 0 {
                if out.len() >= cap {
                    return String::from_utf8_lossy(&out).into_owned();
                }
                let want = remaining.min(8192);
                if !fill(stream, pending, want, timeout).await {
                    return String::from_utf8_lossy(&out).into_owned();
                }
                let n = want.min(pending.len()).min(take);
                out.extend_from_slice(&pending[..n]);
                pending.drain(..n);
                remaining -= n;
                take -= n;
                if check_until(&out, &mut tail_checked) {
                    return String::from_utf8_lossy(&out).into_owned();
                }
            }
            // Trailing CRLF after the chunk.
            if !fill(stream, pending, 2, timeout).await {
                break;
            }
            pending.drain(..2.min(pending.len()));
        }
    } else {
        let mut remaining = content_length.unwrap_or(usize::MAX);
        loop {
            if out.len() >= cap || remaining == 0 {
                break;
            }
            let want = remaining.min(SCAN_CHUNK).min(cap - out.len());
            if !fill(stream, pending, want.min(8192).max(1), timeout).await {
                break;
            }
            let n = want.min(pending.len());
            if n == 0 {
                break;
            }
            out.extend_from_slice(&pending[..n]);
            pending.drain(..n);
            remaining = remaining.saturating_sub(n);
            if check_until(&out, &mut tail_checked) {
                break;
            }
            if content_length.is_none() && pending.is_empty() {
                // No length and nothing buffered: the stream may still have
                // more, but one EOF probe decides it — fill() already blocks
                // on a read, so a short read here means the peer closed.
                if !fill(stream, pending, 1, timeout).await {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Verdict helpers (Go's service_check.go helpers + region.go)
// ---------------------------------------------------------------------------

fn is_ascii_upper(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase())
}

/// Fold a country code to the alpha-2 form Dart renders a flag from, or ""
/// when it is not one. Only Gemini reports alpha-3 (Go's normalizeRegion).
fn normalize_region(code: &str) -> String {
    let code = code.trim().to_ascii_uppercase();
    match code.len() {
        2 => {
            if is_ascii_upper(&code) {
                code
            } else {
                String::new()
            }
        }
        3 => {
            if !is_ascii_upper(&code) {
                return String::new();
            }
            let bytes = ISO3166_PACKED.as_bytes();
            let mut low = 0usize;
            let mut high = bytes.len() / 5;
            while low < high {
                let mid = (low + high) / 2;
                let entry = &ISO3166_PACKED[mid * 5..mid * 5 + 3];
                if entry < code.as_str() {
                    low = mid + 1;
                } else if entry > code.as_str() {
                    high = mid;
                } else {
                    return ISO3166_PACKED[mid * 5 + 3..mid * 5 + 5].to_string();
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

fn item_from(result: &ProbeResult) -> ServiceCheckItem {
    let mut item = ServiceCheckItem {
        delay: result.delay_ms,
        ..Default::default()
    };
    match result.error {
        Some(ProbeError::Timeout(_)) => {
            item.status = TIMEOUT.to_string();
            item.delay = 0;
        }
        Some(ProbeError::Other(_)) => {
            item.status = FAILED.to_string();
            item.delay = 0;
        }
        None => {}
    }
    item
}

/// Go's `answered`: a response arrived and no rule has judged it yet.
fn answered(item: &ServiceCheckItem) -> bool {
    item.status.is_empty()
}

fn status_from_code(code: u16) -> String {
    match code {
        200..=299 => AVAILABLE.to_string(),
        401 | 403 | 429 | 451 => RESTRICTED.to_string(),
        _ => UNAVAILABLE.to_string(),
    }
}

/// Case-insensitive substring search over the body (Go lowercases the body
/// once and its needles are already lowercase).
fn body_contains(result: &ProbeResult, needles: &[&str]) -> bool {
    let lower = result.body.to_ascii_lowercase();
    needles.iter().any(|n| lower.contains(n))
}

/// The string value of a `"key": "value"` pair, tolerating whitespace
/// around the colon. First occurrence wins.
fn json_string(body: &str, key: &str) -> String {
    let pat = format!("\"{}\"", key);
    let mut search_from = 0;
    while let Some(pos) = body[search_from..].find(&pat) {
        let mut i = search_from + pos + pat.len();
        let bytes = body.as_bytes();
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            search_from = search_from + pos + pat.len();
            continue;
        }
        i += 1;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            return String::new();
        }
        i += 1;
        let start = i;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                return body[start..i].to_string();
            }
            i += 1;
        }
        return String::new();
    }
    String::new()
}

fn json_bool(body: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{}\"", key);
    let pos = body.find(&pat)?;
    let mut i = pos + pat.len();
    let bytes = body.as_bytes();
    while i < bytes.len() && (bytes[i] as char).is_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b':' {
        return None;
    }
    i += 1;
    while i < bytes.len() && (bytes[i] as char).is_whitespace() {
        i += 1;
    }
    if body[i..].starts_with("true") {
        Some(true)
    } else if body[i..].starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// A `key=value` line in a `cdn-cgi/trace` body.
fn trace_value(body: &str, key: &str) -> String {
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix(&format!("{}=", key)) {
            return rest.trim().to_string();
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Checkers (Go's core/service_rules.go, same URLs and markers)
// ---------------------------------------------------------------------------

async fn check_reachable(env: &ProbeEnv, url: &str) -> ServiceCheckItem {
    let result = env.get(url, 0).await;
    let mut item = item_from(&result);
    if !item.status.is_empty() {
        return item;
    }
    item.status = status_from_code(result.status_code);
    item
}

async fn check_youtube_premium(env: &ProbeEnv) -> ServiceCheckItem {
    let result = env
        .get("https://www.youtube.com/premium?hl=en", HTML_MAX_BODY)
        .await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return item;
    }
    // Go tries four region patterns in order.
    let mut region = json_string(&result.body, "GL");
    if region.is_empty() {
        region = json_string(&result.body, "countryCode");
    }
    if region.is_empty() {
        region = json_string(&result.body, "country_code");
    }
    if region.is_empty() {
        region = youtube_country_code_tag(&result.body);
    }
    item.region = normalize_region(&region);
    if body_contains(
        &result,
        &[
            "youtube premium is not available in your country",
            "premium is not available in your country",
            "premium is not available in your region",
        ],
    ) {
        item.status = UNSUPPORTED_REGION.to_string();
    } else if (200..300).contains(&result.status_code)
        && body_contains(
            &result,
            &["youtube premium", "ad-free", "\"browseid\":\"spunlimited\""],
        )
    {
        item.status = AVAILABLE.to_string();
    } else {
        item.status = status_from_code(result.status_code);
    }
    item
}

/// `id="country-code" ...> US <` — the first of Go's YouTube patterns.
fn youtube_country_code_tag(body: &str) -> String {
    let Some(pos) = body.find("country-code") else {
        return String::new();
    };
    let after = &body[pos..];
    let Some(gt) = after.find('>') else {
        return String::new();
    };
    let rest = after[gt + 1..].trim_start();
    let code: String = rest.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    if (2..=3).contains(&code.len()) {
        code
    } else {
        String::new()
    }
}

async fn check_chatgpt(env: &ProbeEnv) -> ServiceCheckItem {
    let ios = env.get("https://ios.chat.openai.com/", SMALL_MAX_BODY).await;
    let mut item = item_from(&ios);
    if answered(&item) {
        item.status = chatgpt_ios_status(&ios);
    }

    let trace = env
        .get("https://chat.openai.com/cdn-cgi/trace", SMALL_MAX_BODY)
        .await;
    let trace_item = item_from(&trace);
    if answered(&trace_item) {
        item.region = normalize_region(&trace_value(&trace.body, "loc"));
    }

    let web = env
        .get(
            "https://api.openai.com/compliance/cookie_requirements",
            SMALL_MAX_BODY,
        )
        .await;
    let web_item = item_from(&web);
    if answered(&web_item) && body_contains(&web, &["unsupported_country"]) {
        item.status = UNSUPPORTED_REGION.to_string();
    }
    item
}

fn chatgpt_ios_status(result: &ProbeResult) -> String {
    if body_contains(result, &["you may be connected to a disallowed isp"]) {
        DISALLOWED_ISP.to_string()
    } else if body_contains(result, &["sorry, you have been blocked"]) {
        BLOCKED.to_string()
    } else if body_contains(
        result,
        &["request is not allowed. please try again later."],
    ) {
        AVAILABLE.to_string()
    } else {
        FAILED.to_string()
    }
}

async fn check_claude(env: &ProbeEnv) -> ServiceCheckItem {
    const BLOCKED_REGIONS: [&str; 10] =
        ["AF", "BY", "CN", "CU", "HK", "IR", "KP", "MO", "RU", "SY"];
    let result = env
        .get("https://claude.ai/cdn-cgi/trace", SMALL_MAX_BODY)
        .await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return item;
    }
    let region = normalize_region(&trace_value(&result.body, "loc"));
    if region.is_empty() {
        item.status = FAILED.to_string();
        return item;
    }
    item.region = region.clone();
    item.status = AVAILABLE.to_string();
    if BLOCKED_REGIONS.contains(&region.as_str()) {
        item.status = UNSUPPORTED_REGION.to_string();
    }
    item
}

async fn check_gemini(env: &ProbeEnv) -> ServiceCheckItem {
    const BLOCKED_REGIONS: [&str; 9] = [
        "CHN", "RUS", "BLR", "CUB", "IRN", "PRK", "SYR", "HKG", "MAC",
    ];
    const MARKER: &str = ",2,1,200,\"";
    let result = env
        .scan("https://gemini.google.com", |tail| {
            tail.contains(MARKER)
        })
        .await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return item;
    }
    let Some(index) = result.body.find(MARKER) else {
        item.status = FAILED.to_string();
        return item;
    };
    let start = index + MARKER.len();
    if start + 3 > result.body.len() {
        item.status = FAILED.to_string();
        return item;
    }
    let code = &result.body[start..start + 3];
    if !is_ascii_upper(code) {
        item.status = FAILED.to_string();
        return item;
    }
    item.region = normalize_region(code);
    item.status = AVAILABLE.to_string();
    if BLOCKED_REGIONS.contains(&code) {
        item.status = UNSUPPORTED_REGION.to_string();
    }
    item
}

async fn check_spotify(env: &ProbeEnv) -> ServiceCheckItem {
    let result = env
        .get(
            "https://www.spotify.com/api/content/v1/country-selector?platform=web&format=json",
            SMALL_MAX_BODY,
        )
        .await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return item;
    }
    item.region = normalize_region(&spotify_region(&result));
    match result.status_code {
        403 | 451 => item.status = UNSUPPORTED_REGION.to_string(),
        200..=299 => {
            if body_contains(&result, &["not available in your country"]) {
                item.status = UNSUPPORTED_REGION.to_string();
            } else {
                item.status = AVAILABLE.to_string();
            }
        }
        _ => item.status = status_from_code(result.status_code),
    }
    item
}

/// Spotify's region: the country its redirect landed in, else the payload's
/// countryCode.
fn spotify_region(result: &ProbeResult) -> String {
    if let Ok(url) = url_parts(&result.url) {
        let first = url.path.trim_start_matches('/').split('/').next().unwrap_or("");
        if !first.is_empty() && first != "api" {
            return first.split('-').next().unwrap_or("").to_string();
        }
    }
    json_string(&result.body, "countryCode")
}

async fn check_tiktok(env: &ProbeEnv) -> ServiceCheckItem {
    let result = env
        .scan("https://www.tiktok.com/", |tail| {
            tail.contains("webapp.app-context")
        })
        .await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return item;
    }
    item.status = match result.status_code {
        403 | 451 => UNSUPPORTED_REGION.to_string(),
        200..=299 => {
            if body_contains(
                &result,
                &[
                    "access denied",
                    "not available in your region",
                    "tiktok is not available",
                ],
            ) {
                UNSUPPORTED_REGION.to_string()
            } else {
                AVAILABLE.to_string()
            }
        }
        _ => FAILED.to_string(),
    };
    item.region = normalize_region(&tiktok_region(&result.body));
    item
}

/// The visitor's country is the one in the web app's context; the page also
/// names its serving cluster "region" ("EU-TTP2").
fn tiktok_region(body: &str) -> String {
    let Some(pos) = body.find("webapp.app-context") else {
        return String::new();
    };
    let after = &body[pos..];
    let Some(end) = after.find('}') else {
        return String::new();
    };
    json_string(&after[..end], "region")
}

async fn check_bilibili(env: &ProbeEnv) -> ServiceCheckItem {
    const MAINLAND: &str = "https://api.bilibili.com/pgc/player/web/playurl?avid=82846771&qn=0&type=&otype=json&ep_id=307247&fourk=1&fnver=0&fnval=16&module=bangumi";
    const HK_MO_TW: &str = "https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&qn=0&type=&otype=json&ep_id=183799&fourk=1&fnver=0&fnval=16&module=bangumi";
    let item = bilibili_episode(env, MAINLAND).await;
    match item.status.as_str() {
        AVAILABLE => {
            let mut item = item;
            item.region = "CN".to_string();
            item
        }
        UNSUPPORTED_REGION => bilibili_episode(env, HK_MO_TW).await,
        _ => item,
    }
}

async fn bilibili_episode(env: &ProbeEnv, url: &str) -> ServiceCheckItem {
    let result = env.get(url, SMALL_MAX_BODY).await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return item;
    }
    item.status = match bilibili_code(&result.body).as_deref() {
        Some("0") => AVAILABLE.to_string(),
        Some("-10403") => UNSUPPORTED_REGION.to_string(),
        _ => FAILED.to_string(),
    };
    item
}

/// The leading `{"code": N` of a playurl answer.
fn bilibili_code(body: &str) -> Option<String> {
    let body = body.trim_start();
    let body = body.strip_prefix('{')?;
    let pos = body.find("\"code\"")?;
    let mut i = pos + 6;
    let bytes = body.as_bytes();
    while i < bytes.len() && (bytes[i] as char).is_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b':' {
        return None;
    }
    i += 1;
    while i < bytes.len() && (bytes[i] as char).is_whitespace() {
        i += 1;
    }
    let start = i;
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
    }
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        None
    } else {
        Some(body[start..i].to_string())
    }
}

async fn check_discord(env: &ProbeEnv) -> ServiceCheckItem {
    let result = env
        .get(
            "https://discord.com/api/v9/auth/location-metadata",
            SMALL_MAX_BODY,
        )
        .await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return item;
    }
    item.status = status_from_code(result.status_code);
    if item.status == AVAILABLE {
        item.region = normalize_region(&json_string(&result.body, "country_code"));
    }
    item
}

async fn check_prime_video(env: &ProbeEnv) -> ServiceCheckItem {
    let result = env
        .scan("https://www.primevideo.com", |tail| {
            tail.contains("isServiceRestricted") || tail.contains("currentTerritory")
        })
        .await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return item;
    }
    if result.body.contains("isServiceRestricted") {
        item.status = UNSUPPORTED_REGION.to_string();
        return item;
    }
    let region = json_string(&result.body, "currentTerritory");
    if region.is_empty() {
        item.status = FAILED.to_string();
        return item;
    }
    item.region = normalize_region(&region);
    item.status = AVAILABLE.to_string();
    item
}

async fn check_netflix(env: &ProbeEnv) -> ServiceCheckItem {
    if let Some(item) = netflix_from_cdn(env).await {
        if item.status == AVAILABLE || item.status == BLOCKED {
            return item;
        }
    }

    let first = env
        .get("https://www.netflix.com/title/81280792", 0)
        .await;
    let first_item = item_from(&first);
    if !answered(&first_item) {
        return first_item;
    }
    let second = env
        .get("https://www.netflix.com/title/70143836", 0)
        .await;
    let second_item = item_from(&second);
    if !answered(&second_item) {
        return second_item;
    }

    let mut item = first_item;
    if first.status_code == 404 && second.status_code == 404 {
        item.status = ORIGINALS_ONLY.to_string();
    } else if first.status_code == 403 || second.status_code == 403 {
        item.status = UNSUPPORTED_REGION.to_string();
    } else if matches!(first.status_code, 200 | 301) || matches!(second.status_code, 200 | 301) {
        item.status = AVAILABLE.to_string();
        item.region = netflix_region(env).await;
    } else {
        item.status = status_from_code(first.status_code);
    }
    item
}

/// The country out of the redirect Netflix would send a visitor to, so the
/// redirect must not be followed.
async fn netflix_region(env: &ProbeEnv) -> String {
    let mut req = ProbeRequest::get("https://www.netflix.com/title/80018499", 0);
    req.no_redirect = true;
    let result = env.send(req).await;
    if result.error.is_some() {
        return String::new();
    }
    let Some(location) = &result.location else {
        return String::new();
    };
    let segments: Vec<&str> = location.split('/').collect();
    if segments.len() < 4 {
        return String::new();
    }
    normalize_region(segments[3].split('-').next().unwrap_or(""))
}

async fn netflix_from_cdn(env: &ProbeEnv) -> Option<ServiceCheckItem> {
    let result = env.get(NETFLIX_FAST_URL, SMALL_MAX_BODY).await;
    let mut item = item_from(&result);
    if !answered(&item) {
        return Some(item);
    }
    if result.status_code == 403 {
        item.status = BLOCKED.to_string();
        return Some(item);
    }
    let country = fast_country(&result.body)?;
    item.region = normalize_region(&country);
    item.status = AVAILABLE.to_string();
    Some(item)
}

/// The first target's `location.country` in the fast.com payload.
fn fast_country(body: &str) -> Option<String> {
    let pos = body.find("\"targets\"")?;
    let after = &body[pos..];
    let loc = after.find("\"location\"")?;
    let after = &after[loc..];
    let country = json_string(after, "country");
    if country.is_empty() {
        None
    } else {
        Some(country)
    }
}

/// Disney+ walks the browser hand-shake: register a device, exchange the
/// assertion for a refresh token, then ask the session which region it
/// landed in. Any step can answer on its own that the address is not welcome.
async fn check_disney_plus(env: &ProbeEnv) -> ServiceCheckItem {
    let device_req = ProbeRequest {
        method: "POST",
        url: "https://disney.api.edge.bamgrid.com/devices".to_string(),
        headers: vec![
            ("authorization".to_string(), DISNEY_AUTH_HEADER.to_string()),
            (
                "content-type".to_string(),
                "application/json; charset=UTF-8".to_string(),
            ),
        ],
        body: br#"{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}"#.to_vec(),
        max_body: SMALL_MAX_BODY,
        no_redirect: false,
        until: None,
    };
    let device = env.send(device_req).await;
    let mut item = item_from(&device);
    if !answered(&item) {
        return item;
    }
    if device.status_code == 403 {
        item.status = BLOCKED.to_string();
        return item;
    }
    let assertion = json_string(&device.body, "assertion");
    if assertion.is_empty() {
        item.status = FAILED.to_string();
        return item;
    }

    let form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&latitude=0&longitude=0&platform=browser&subject_token={}&subject_token_type=urn:bamtech:params:oauth:token-type:device",
        url_encode(&assertion)
    );
    let token = env
        .send(ProbeRequest {
            method: "POST",
            url: "https://disney.api.edge.bamgrid.com/token".to_string(),
            headers: vec![
                ("authorization".to_string(), DISNEY_AUTH_HEADER.to_string()),
                (
                    "content-type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                ),
            ],
            body: form.into_bytes(),
            max_body: SMALL_MAX_BODY,
            no_redirect: false,
            until: None,
        })
        .await;
    let token_item = item_from(&token);
    if !answered(&token_item) {
        return token_item;
    }
    if token.body.contains("forbidden-location") || token.body.contains("403 ERROR") {
        item.status = BLOCKED.to_string();
        return item;
    }
    let refresh = json_string(&token.body, "refresh_token");
    if refresh.is_empty() {
        item.status = FAILED.to_string();
        return item;
    }

    let query = format!(
        "{{\"query\":\"mutation refreshToken($input: RefreshTokenInput!) {{ refreshToken(refreshToken: $input) {{ activeSession {{ sessionId }} }} }}\",\"variables\":{{\"input\":{{\"refreshToken\":\"{}\"}}}}}}",
        refresh
    );
    let session = env
        .send(ProbeRequest {
            method: "POST",
            url: "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql".to_string(),
            headers: vec![
                ("authorization".to_string(), DISNEY_AUTH_HEADER.to_string()),
                (
                    "content-type".to_string(),
                    "application/json".to_string(),
                ),
            ],
            body: query.into_bytes(),
            max_body: SMALL_MAX_BODY,
            no_redirect: false,
            until: None,
        })
        .await;
    let session_item = item_from(&session);
    if !answered(&session_item) || session.body.is_empty() || session.status_code >= 400 {
        item.status = FAILED.to_string();
        return item;
    }
    let region = normalize_region(&json_string(&session.body, "countryCode"));
    if region.is_empty() {
        item.status = UNAVAILABLE.to_string();
        return item;
    }
    item.region = region;
    item.status = match json_bool(&session.body, "inSupportedLocation") {
        Some(true) => AVAILABLE.to_string(),
        Some(false) => COMING_SOON.to_string(),
        None => FAILED.to_string(),
    };
    item
}

/// Minimal percent-encoding for a query value (Go's url.QueryEscape).
fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn url_parts(url: &str) -> Result<UrlParts, ()> {
    let parsed = parse_url(url).ok_or(())?;
    Ok(UrlParts { path: parsed.path })
}

struct UrlParts {
    path: String,
}

async fn run_checker(name: &str, env: &ProbeEnv) -> ServiceCheckItem {
    let mut item = match name {
        "google" => {
            check_reachable(env, "https://www.google.com/generate_204").await
        }
        "github" => check_reachable(env, "https://github.com/").await,
        "youtube" => check_youtube_premium(env).await,
        "chatgpt" => check_chatgpt(env).await,
        "claude" => check_claude(env).await,
        "gemini" => check_gemini(env).await,
        "netflix" => check_netflix(env).await,
        "disney-plus" => check_disney_plus(env).await,
        "prime-video" => check_prime_video(env).await,
        "spotify" => check_spotify(env).await,
        "tiktok" => check_tiktok(env).await,
        "discord" => check_discord(env).await,
        "bilibili" => check_bilibili(env).await,
        _ => ServiceCheckItem::default(),
    };
    item.name = name.to_string();
    item
}

// ---------------------------------------------------------------------------
// Sweep + method handler
// ---------------------------------------------------------------------------

pub fn handle_service_check(call: &MethodCall) -> Vec<u8> {
    #[derive(Deserialize, Default)]
    struct Params {
        #[serde(rename = "proxy-name", default)]
        proxy_name: String,
        #[serde(default)]
        names: Vec<String>,
        timeout: i64,
    }
    let params: Params = serde_json::from_value(call.arguments.clone()).unwrap_or_default();
    let timeout_ms = if params.timeout > 0 { params.timeout } else { 5000 };
    let proxy_name = params.proxy_name.clone();
    let names = params.names.clone();
    let future = async move {
        match crate::runtime_state::engine().await {
            Some(engine) => run_sweep(engine, proxy_name, names, timeout_ms).await,
            None => Value::Array(Vec::new()),
        }
    };
    ok(&call.id, block_on(future).unwrap_or(Value::Array(Vec::new())))
}

async fn run_sweep(
    engine: Arc<Engine>,
    proxy_name: String,
    names: Vec<String>,
    timeout_ms: i64,
) -> Value {
    let wanted: Vec<&'static str> = if names.is_empty() {
        ALL_SERVICES.to_vec()
    } else {
        names
            .iter()
            .filter_map(|n| ALL_SERVICES.iter().find(|c| **c == n.as_str()).copied())
            .collect()
    };
    let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
    let deadline = timeout * SWEEP_BUDGET_FACTOR;
    let semaphore = Arc::new(Semaphore::new(SWEEP_CONCURRENCY));
    let mut set: JoinSet<(usize, ServiceCheckItem)> = JoinSet::new();
    for (i, name) in wanted.iter().enumerate() {
        let env = ProbeEnv::new(engine.clone(), proxy_name.clone(), timeout);
        let permit_sem = semaphore.clone();
        let name = *name;
        set.spawn(async move {
            // The permit is held for the whole check (Go's per-service slot).
            let _permit = permit_sem.acquire().await;
            let item = run_checker(name, &env).await;
            (i, item)
        });
    }
    let mut items: Vec<Option<ServiceCheckItem>> = vec![];
    items.resize_with(wanted.len(), || None);
    let collect = async {
        while let Some(joined) = set.join_next().await {
            if let Ok((i, item)) = joined {
                items[i] = Some(item);
            }
        }
    };
    if tokio::time::timeout(deadline, collect).await.is_err() {
        set.abort_all();
    }
    let (_, version) = super::route_snapshot().await;
    let epoch = crate::runtime_state::core_epoch();
    let checked_at = now_millis();
    let out: Vec<Value> = wanted
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let item = items[i].take().unwrap_or(ServiceCheckItem {
                name: name.to_string(),
                status: FAILED.to_string(),
                ..Default::default()
            });
            json!({
                "name": item.name,
                "status": item.status,
                "region": item.region,
                "delay": item.delay,
                "chains": Vec::<String>::new(),
                "checked-at": checked_at,
                "core-epoch": epoch,
                "picks-version": version,
            })
        })
        .collect();
    Value::Array(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_region_folds_alpha3_and_rejects_junk() {
        assert_eq!(normalize_region("US"), "US");
        assert_eq!(normalize_region("us"), "US");
        assert_eq!(normalize_region("USA"), "US");
        assert_eq!(normalize_region("CHN"), "CN");
        assert_eq!(normalize_region("GBR"), "GB");
        assert_eq!(normalize_region("XX"), "XX");
        assert_eq!(normalize_region("XXX"), "");
        assert_eq!(normalize_region("U"), "");
        assert_eq!(normalize_region(""), "");
    }

    #[test]
    fn json_string_finds_first_quoted_value() {
        let body = r#"{"GL": "US", "countryCode":"JP", "nested": {"GL": "CN"}}"#;
        assert_eq!(json_string(body, "GL"), "US");
        assert_eq!(json_string(body, "countryCode"), "JP");
        assert_eq!(json_string(body, "missing"), "");
    }

    #[test]
    fn bilibili_code_reads_leading_code() {
        assert_eq!(
            bilibili_code(r#"{"code":0,"message":"0","ttl":1}"#).as_deref(),
            Some("0")
        );
        assert_eq!(
            bilibili_code("  { \"code\" : -10403 }").as_deref(),
            Some("-10403")
        );
        assert_eq!(bilibili_code("not json"), None);
    }

    #[test]
    fn youtube_tag_reads_country_code() {
        let body = r#"<div id="country-code">US</div>"#;
        assert_eq!(youtube_country_code_tag(body), "US");
        assert_eq!(youtube_country_code_tag("no tag here"), "");
    }

    #[test]
    fn redirect_resolution_follows_go_rules() {
        let base = parse_url("https://www.netflix.com/title/80018499").unwrap();
        assert_eq!(
            resolve_redirect(&base, "https://example.com/x").as_deref(),
            Some("https://example.com/x")
        );
        assert_eq!(
            resolve_redirect(&base, "/gb/title/123").as_deref(),
            Some("https://www.netflix.com/gb/title/123")
        );
        assert_eq!(
            resolve_redirect(&base, "other").as_deref(),
            Some("https://www.netflix.com/title/other")
        );
    }

    #[test]
    fn status_from_code_matches_go() {
        assert_eq!(status_from_code(200), "available");
        assert_eq!(status_from_code(301), "unavailable");
        assert_eq!(status_from_code(403), "restricted");
        assert_eq!(status_from_code(429), "restricted");
        assert_eq!(status_from_code(451), "restricted");
        assert_eq!(status_from_code(500), "unavailable");
    }
}
