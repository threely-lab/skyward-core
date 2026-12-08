use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use tokio::task::JoinHandle;

use super::Resource;
use crate::tunnel::Engine;

pub struct Settings {
    auto_update: bool,
    interval: u64,
    urls: std::collections::HashMap<String, String>,
}

impl From<&crate::config::Config> for Settings {
    fn from(config: &crate::config::Config) -> Self {
        Self {
            auto_update: config.geo_auto_update,
            interval: config.geo_update_interval,
            urls: config
                .geox_url
                .iter()
                .map(|(key, value)| (key.to_ascii_lowercase(), value.clone()))
                .collect(),
        }
    }
}

impl Settings {
    fn url(&self, resource: Resource) -> String {
        self.urls
            .get(&resource.name().to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| {
                format!(
                    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/{}",
                    resource.file()
                )
            })
    }
}

pub fn patch(engine: &Engine, arguments: &serde_json::Value) {
    let mut settings = engine
        .geo_settings
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(value) = arguments.get("geo-auto-update").and_then(|v| v.as_bool()) {
        settings.auto_update = value;
    }
    if let Some(value) = arguments
        .get("geo-update-interval")
        .and_then(|v| v.as_u64())
    {
        settings.interval = value.max(1);
    }
    if let Some(values) = arguments.get("geox-url").and_then(|v| v.as_object()) {
        for (key, value) in values {
            if let Some(url) = value.as_str() {
                settings
                    .urls
                    .insert(key.to_ascii_lowercase(), url.to_string());
            }
        }
    }
    drop(settings);
    WAKE.notify_one();
}

struct Tasks {
    generation: u64,
    worker: Option<(Weak<Engine>, JoinHandle<()>)>,
    manual: Vec<JoinHandle<()>>,
}

static TASKS: Mutex<Tasks> = Mutex::new(Tasks {
    generation: 0,
    worker: None,
    manual: Vec::new(),
});
static CLAIMED: [AtomicBool; 4] = [const { AtomicBool::new(false) }; 4];
static UPDATES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static WAIT_FOR_VPN: AtomicBool = AtomicBool::new(cfg!(target_os = "android"));
static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub fn wait_for_vpn(wait: bool) {
    WAIT_FOR_VPN.store(wait, Ordering::Relaxed);
}

fn ready() -> bool {
    !WAIT_FOR_VPN.load(Ordering::Relaxed) || crate::jni::protect_ready()
}

pub fn start(engine: Arc<Engine>) {
    let Some(runtime) = crate::jni::tokio_runtime() else {
        return;
    };
    let mut tasks = TASKS.lock().unwrap_or_else(|e| e.into_inner());
    if !ready() {
        return;
    }
    let generation = tasks.generation;
    if tasks.worker.as_ref().is_some_and(|(active, task)| {
        !task.is_finished() && active.ptr_eq(&Arc::downgrade(&engine))
    }) {
        return;
    }
    if let Some((_, previous)) = tasks.worker.take() {
        previous.abort();
    }
    let weak = Arc::downgrade(&engine);
    let task_weak = weak.clone();
    let task = runtime.spawn(async move {
        loop {
            let Some(engine) = task_weak.upgrade() else { return };
            let Some(home) = crate::mobile::home_dir() else { return };
            let mut failed = false;
            for resource in Resource::ALL {
                let _guard = UPDATES.lock().await;
                if due(&engine, &home, resource) {
                    let result = match Completion::claim(resource) {
                        Ok(completion) => download(&engine, &home, resource, generation, completion).await,
                        Err(error) => Err(error),
                    };
                    if let Err(error) = result {
                        crate::jni::emit_log_event(&format!("[rust-core] {}: {}", resource.name(), error));
                        failed = true;
                    }
                }
            }
            drop(engine);
            tokio::select! {
                _ = tokio::time::sleep(if failed { Duration::from_secs(30) } else { Duration::from_secs(20 * 60) }) => {},
                _ = WAKE.notified() => {},
            }
        }
    });
    tasks.worker = Some((weak, task));
}

pub fn stop() {
    let mut tasks = TASKS.lock().unwrap_or_else(|e| e.into_inner());
    tasks.generation = tasks.generation.wrapping_add(1);
    if let Some((_, task)) = tasks.worker.take() {
        task.abort();
    }
    for task in tasks.manual.drain(..) {
        task.abort();
    }
}

fn due(engine: &Engine, home: &Path, resource: Resource) -> bool {
    if !resource.loaded(&engine.geo) {
        return true;
    }
    let settings = engine
        .geo_settings
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if !settings.auto_update {
        return false;
    }
    let age = std::fs::metadata(resource.path(home))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok());
    age.is_none_or(|age| age >= Duration::from_secs(settings.interval.max(1).saturating_mul(3600)))
}

pub(crate) fn request_update(
    engine: Arc<Engine>,
    home: PathBuf,
    resource: Resource,
) -> Result<(), String> {
    let runtime = crate::jni::tokio_runtime().ok_or("core runtime unavailable")?;
    let mut tasks = TASKS.lock().unwrap_or_else(|e| e.into_inner());
    if !ready() {
        return Err("VPN is not ready for Geo downloads".into());
    }
    let generation = tasks.generation;
    let completion = Completion::claim(resource)?;
    tasks.manual.retain(|task| !task.is_finished());
    tasks.manual.push(runtime.spawn(async move {
        let _guard = UPDATES.lock().await;
        if let Err(error) = download(&engine, &home, resource, generation, completion).await {
            crate::jni::emit_log_event(&format!(
                "[rust-core] updateGeoData {}: {}",
                resource.name(),
                error
            ));
        }
    }));
    Ok(())
}

fn download_url(engine: &Engine, resource: Resource) -> String {
    engine
        .geo_settings
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .url(resource)
}

pub(crate) fn install_current(
    engine: &Engine,
    home: &Path,
    resource: Resource,
    bytes: &[u8],
    generation: u64,
    url: &str,
) -> Result<(), String> {
    let tasks = TASKS.lock().unwrap_or_else(|e| e.into_inner());
    if tasks.generation != generation || !ready() {
        return Err("Geo download canceled".into());
    }
    let settings = engine
        .geo_settings
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if settings.url(resource) != url {
        return Err("Geo download URL changed; retry".into());
    }
    resource.install(home, bytes, &engine.geo)?;
    crate::runtime_state::bump_core_epoch();
    Ok(())
}

async fn download(
    engine: &Engine,
    home: &Path,
    resource: Resource,
    generation: u64,
    mut completion: Completion,
) -> Result<usize, String> {
    let result = async {
        if !ready() {
            return Err("VPN is not ready for Geo downloads".into());
        }
        if !crate::runtime_state::engine()
            .await
            .is_some_and(|active| std::ptr::eq(active.as_ref(), engine))
        {
            return Err("config changed before Geo download; retry".into());
        }
        let url = download_url(engine, resource);
        if !url.starts_with("https://") {
            return Err("Geo downloads require HTTPS".to_string());
        }
        let mode = engine.mode.read().await.clone();
        let proxy = engine
            .rules
            .rules
            .iter()
            .rev()
            .find(|rule| rule.kind == crate::rules::RuleKind::Match)
            .map(|rule| rule.target.as_str())
            .unwrap_or(
                if engine.config.proxies.is_empty() && engine.config.proxy_providers.is_empty() {
                    "DIRECT"
                } else {
                    "GLOBAL"
                },
            );
        let proxy = match mode.as_str() {
            "global" => "GLOBAL",
            "direct" => "DIRECT",
            _ => proxy,
        };
        let bytes = crate::fetch::fetch_geo(&url, engine, proxy)
            .await
            .map_err(|e| e.to_string())?;
        crate::runtime_state::install_geo(engine, home, resource, &bytes, generation, &url).await?;
        Ok(bytes.len())
    }
    .await;
    completion.error = result.as_ref().err().cloned();
    result
}

struct Completion {
    resource: Resource,
    error: Option<String>,
}

impl Completion {
    fn claim(resource: Resource) -> Result<Self, String> {
        if CLAIMED[resource as usize]
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(format!(
                "geo update already in progress: {}",
                resource.name()
            ));
        }
        event(resource, true, None);
        Ok(Self {
            resource,
            error: Some("download canceled".into()),
        })
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        event(self.resource, false, self.error.as_deref());
        CLAIMED[self.resource as usize].store(false, Ordering::Release);
    }
}

fn event(resource: Resource, updating: bool, error: Option<&str>) {
    crate::jni::emit_event_json(&serde_json::json!({
        "type": "geo-update",
        "data": { "type": resource.name(), "updating": updating, "skipped": false, "error": error }
    }).to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn missing_files_are_due_even_when_periodic_updates_are_disabled() {
        let mut config = crate::config::Config::default();
        config.geo_auto_update = false;
        let dir = std::env::temp_dir().join(format!("skyward-geo-due-{}", rand::random::<u64>()));
        let engine = Engine::new(
            config,
            Arc::new(crate::common::TrafficStats::default()),
            &dir,
        )
        .await;
        for resource in Resource::ALL {
            assert!(due(&engine, &dir, resource));
        }
    }

    #[tokio::test]
    async fn cached_files_follow_interval_and_live_settings() {
        let dir = std::env::temp_dir().join(format!("skyward-geo-age-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = [
            0x0a, 0x0e, 0x0a, 0x02, b'C', b'N', 0x12, 0x08, 0x0a, 0x04, 1, 2, 3, 0, 0x10, 0x18,
        ];
        let path = dir.join("geoip.dat");
        std::fs::write(&path, bytes).unwrap();
        let engine = Engine::new(
            crate::config::Config::default(),
            Arc::new(crate::common::TrafficStats::default()),
            &dir,
        )
        .await;
        assert!(engine.geo.geoip.contains("cn", "1.2.3.4".parse().unwrap()));
        assert!(!due(&engine, &dir, Resource::GeoIp));
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_times(
            std::fs::FileTimes::new()
                .set_modified(SystemTime::now() - Duration::from_secs(48 * 3600)),
        )
        .unwrap();
        assert!(due(&engine, &dir, Resource::GeoIp));
        patch(&engine, &serde_json::json!({"geo-auto-update": false}));
        assert!(!due(&engine, &dir, Resource::GeoIp));
        patch(
            &engine,
            &serde_json::json!({"geo-auto-update": true, "geo-update-interval": 72}),
        );
        assert!(!due(&engine, &dir, Resource::GeoIp));
        drop(file);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn duplicate_updates_are_rejected_and_cancel_releases_the_claim() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        for resource in Resource::ALL {
            let update = Completion::claim(resource).unwrap();
            assert!(Completion::claim(resource).is_err());
            drop(update);
            assert!(Completion::claim(resource).is_ok());
        }
    }

    #[tokio::test]
    async fn bundled_mmdb_and_asn_use_configured_urls_and_update_intervals() {
        let dir = std::env::temp_dir().join(format!("skyward-mmdb-due-{}", rand::random::<u64>()));
        let geo = super::super::GeoData::default();
        Resource::Mmdb.install(&dir, include_bytes!("../../tests/fixtures/maxmind/GeoIP2-Country-Test.mmdb"), &geo).unwrap();
        Resource::Asn.install(&dir, include_bytes!("../../tests/fixtures/maxmind/GeoLite2-ASN-Test.mmdb"), &geo).unwrap();
        let engine = Engine::new(crate::config::Config::default(), Arc::new(crate::common::TrafficStats::default()), &dir).await;
        for resource in [Resource::Mmdb, Resource::Asn] {
            assert!(!due(&engine, &dir, resource));
            let file = std::fs::OpenOptions::new().write(true).open(resource.path(&dir)).unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(SystemTime::now() - Duration::from_secs(48 * 3600))).unwrap();
            assert!(due(&engine, &dir, resource));
            patch(&engine, &serde_json::json!({"geo-auto-update": false}));
            assert!(!due(&engine, &dir, resource));
            patch(&engine, &serde_json::json!({"geo-auto-update": true}));
            drop(file);
        }
        assert!(download_url(&engine, Resource::Mmdb).ends_with("/geoip.metadb"));
        assert!(download_url(&engine, Resource::Asn).ends_with("/GeoLite2-ASN.mmdb"));
        patch(&engine, &serde_json::json!({"geox-url": {"mmdb": "https://example.com/country", "asn": "https://example.com/asn"}}));
        assert_eq!(download_url(&engine, Resource::Mmdb), "https://example.com/country");
        assert_eq!(download_url(&engine, Resource::Asn), "https://example.com/asn");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn first_install_rejects_stopped_and_superseded_downloads() {
        let _guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let dir =
            std::env::temp_dir().join(format!("skyward-geo-lifecycle-{}", rand::random::<u64>()));
        let bytes = [
            0x0a, 0x0e, 0x0a, 0x02, b'C', b'N', 0x12, 0x08, 0x0a, 0x04, 1, 2, 3, 0, 0x10, 0x18,
        ];
        let engine = crate::runtime_state::apply_config(
            crate::config::Config::default(),
            dir.join("config.yaml"),
            dir.clone(),
        )
        .await;
        let generation = TASKS.lock().unwrap().generation;
        let url = download_url(&engine, Resource::GeoIp);
        crate::runtime_state::install_geo(&engine, &dir, Resource::GeoIp, &bytes, generation, &url)
            .await
            .unwrap();
        assert!(engine.geo.geoip.contains("cn", "1.2.3.4".parse().unwrap()));
        assert!(super::super::GeoData::load(&dir)
            .geoip
            .contains("cn", "1.2.3.4".parse().unwrap()));
        stop();
        assert!(crate::runtime_state::install_geo(
            &engine,
            &dir,
            Resource::GeoIp,
            &bytes,
            generation,
            &url
        )
        .await
        .is_err());
        let generation = TASKS.lock().unwrap().generation;
        patch(
            &engine,
            &serde_json::json!({"geox-url": {"geoip": "https://example.com/new.dat"}}),
        );
        assert!(crate::runtime_state::install_geo(
            &engine,
            &dir,
            Resource::GeoIp,
            &bytes,
            generation,
            &url
        )
        .await
        .is_err());
        crate::runtime_state::apply_config(
            crate::config::Config::default(),
            dir.join("config.yaml"),
            dir.clone(),
        )
        .await;
        let generation = TASKS.lock().unwrap().generation;
        assert!(crate::runtime_state::install_geo(
            &engine,
            &dir,
            Resource::GeoIp,
            &bytes,
            generation,
            &url
        )
        .await
        .is_err());
        assert_eq!(std::fs::read(dir.join("geoip.dat")).unwrap(), bytes);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
