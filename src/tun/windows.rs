use std::ffi::{c_void, CString};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::RawSocket;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;
use tokio::sync::Notify;

use super::windows_config::Settings;
use super::{TunConfig, TunDevice, TunOptions};

type Handle = *mut c_void;
type CreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> Handle;
type CloseAdapter = unsafe extern "system" fn(Handle);
type GetLuid = unsafe extern "system" fn(Handle, *mut u64);
type StartSession = unsafe extern "system" fn(Handle, u32) -> Handle;
type EndSession = unsafe extern "system" fn(Handle);
type ReceivePacket = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
type ReleasePacket = unsafe extern "system" fn(Handle, *const u8);
type AllocatePacket = unsafe extern "system" fn(Handle, u32) -> *mut u8;
type SendPacket = unsafe extern "system" fn(Handle, *const u8);

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(path: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: Handle) -> i32;
}
#[link(name = "iphlpapi")]
extern "system" {
    fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
}
#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(socket: RawSocket, level: i32, option: i32, value: *const u8, len: i32) -> i32;
    fn WSAGetLastError() -> i32;
}
#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

struct Wintun {
    module: Handle,
    create: CreateAdapter,
    close: CloseAdapter,
    luid: GetLuid,
    start: StartSession,
    end: EndSession,
    receive: ReceivePacket,
    release: ReleasePacket,
    allocate: AllocatePacket,
    send: SendPacket,
}

// Wintun's API is thread-safe; every handle remains owned until the last reader exits.
unsafe impl Send for Wintun {}
unsafe impl Sync for Wintun {}

impl Wintun {
    fn load() -> io::Result<Arc<Self>> {
        let path = std::env::current_exe()?.with_file_name("wintun.dll");
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            let module = LoadLibraryExW(path.as_ptr(), ptr::null_mut(), 0x00000100 | 0x00000800);
            if module.is_null() {
                return Err(io::Error::other(format!("Cannot load bundled wintun.dll: {}", io::Error::last_os_error())));
            }
            macro_rules! symbol {
                ($name:literal, $ty:ty) => {{
                    let name = CString::new($name).unwrap();
                    let address = GetProcAddress(module, name.as_ptr().cast());
                    if address.is_null() {
                        let error = io::Error::last_os_error();
                        FreeLibrary(module);
                        return Err(error);
                    }
                    std::mem::transmute::<*mut c_void, $ty>(address)
                }};
            }
            Ok(Arc::new(Self {
                module,
                create: symbol!("WintunCreateAdapter", CreateAdapter),
                close: symbol!("WintunCloseAdapter", CloseAdapter),
                luid: symbol!("WintunGetAdapterLUID", GetLuid),
                start: symbol!("WintunStartSession", StartSession),
                end: symbol!("WintunEndSession", EndSession),
                receive: symbol!("WintunReceivePacket", ReceivePacket),
                release: symbol!("WintunReleaseReceivePacket", ReleasePacket),
                allocate: symbol!("WintunAllocateSendPacket", AllocatePacket),
                send: symbol!("WintunSendPacket", SendPacket),
            }))
        }
    }
}

impl Drop for Wintun {
    fn drop(&mut self) { unsafe { FreeLibrary(self.module); } }
}

struct Adapter {
    api: Arc<Wintun>,
    handle: Handle,
    session: Handle,
    index: u32,
}

unsafe impl Send for Adapter {}
unsafe impl Sync for Adapter {}

impl Adapter {
    fn create(settings: &Settings) -> io::Result<Arc<Self>> {
        let api = Wintun::load()?;
        let name: Vec<u16> = settings.device.encode_utf16().chain(Some(0)).collect();
        let kind: Vec<u16> = "Skyward".encode_utf16().chain(Some(0)).collect();
        unsafe {
            let handle = (api.create)(name.as_ptr(), kind.as_ptr(), ptr::null());
            if handle.is_null() {
                return Err(io::Error::other(format!("Create Wintun adapter failed (enable the privileged Helper): {}", io::Error::last_os_error())));
            }
            let mut adapter = Self { api, handle, session: ptr::null_mut(), index: 0 };
            let mut luid = 0;
            (adapter.api.luid)(handle, &mut luid);
            let error = ConvertInterfaceLuidToIndex(&luid, &mut adapter.index);
            if error != 0 { return Err(io::Error::from_raw_os_error(error as i32)); }
            adapter.session = (adapter.api.start)(handle, 4 * 1024 * 1024);
            if adapter.session.is_null() { return Err(io::Error::last_os_error()); }
            Ok(Arc::new(adapter))
        }
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() { (self.api.end)(self.session); }
            (self.api.close)(self.handle);
        }
    }
}

struct Device(Arc<Adapter>);

impl Read for Device {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        unsafe {
            let mut len = 0;
            let packet = (self.0.api.receive)(self.0.session, &mut len);
            if packet.is_null() {
                let error = io::Error::last_os_error();
                return Err(if error.raw_os_error() == Some(259) { io::ErrorKind::WouldBlock.into() } else { error });
            }
            let result = if len as usize > buffer.len() {
                Err(io::ErrorKind::InvalidInput.into())
            } else {
                ptr::copy_nonoverlapping(packet, buffer.as_mut_ptr(), len as usize);
                Ok(len as usize)
            };
            (self.0.api.release)(self.0.session, packet);
            result
        }
    }
}

impl Write for Device {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() > 65535 { return Err(io::ErrorKind::InvalidInput.into()); }
        unsafe {
            let packet = (self.0.api.allocate)(self.0.session, buffer.len() as u32);
            if packet.is_null() { return Err(io::Error::last_os_error()); }
            ptr::copy_nonoverlapping(buffer.as_ptr(), packet, buffer.len());
            (self.0.api.send)(self.0.session, packet);
            Ok(buffer.len())
        }
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

#[derive(Clone, Copy, Default, Deserialize)]
struct Bypass { ipv4: u32, ipv6: u32 }

static BYPASS: RwLock<Option<Bypass>> = RwLock::new(None);
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

struct Session {
    settings: Settings,
    engine: Arc<crate::tunnel::Engine>,
    cancel: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
    _adapter: Arc<Adapter>,
}

pub fn active() -> bool { BYPASS.read().unwrap().is_some() }

pub fn protect_socket(socket: RawSocket, destination: IpAddr) -> io::Result<()> {
    if destination.is_loopback() { return Ok(()); }
    let Some(bypass) = *BYPASS.read().unwrap() else { return Ok(()); };
    let index = if destination.is_ipv4() { bypass.ipv4 } else { bypass.ipv6 };
    if index == 0 {
        return Err(io::Error::new(io::ErrorKind::NetworkUnreachable, "No physical default interface for TUN outbound"));
    }
    let value = if destination.is_ipv4() { index.to_be() } else { index };
    let level = if destination.is_ipv4() { 0 } else { 41 };
    unsafe {
        if setsockopt(socket, level, 31, (&value as *const u32).cast(), 4) != 0 {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
    }
    Ok(())
}

fn network_command(input: serde_json::Value) -> Result<String, String> {
    let system = std::env::var_os("SystemRoot").ok_or("SystemRoot is unavailable")?;
    let executable = std::path::PathBuf::from(system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let mut child = Command::new(executable)
        .args(["-NoProfile", "-NonInteractive", "-Command", include_str!("windows-network.ps1")])
        .creation_flags(0x08000000)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| e.to_string())?;
    let payload = serde_json::to_vec(&input).map_err(|e| e.to_string())?;
    child.stdin.take().unwrap().write_all(&payload).map_err(|e| e.to_string())?;
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("Windows TUN network setup failed: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn sync(engine: Arc<crate::tunnel::Engine>, config: &serde_json::Value) -> Result<(), String> {
    let settings = Settings::from_config(config)?;
    let mut session = SESSION.lock().unwrap();
    if session.as_ref().is_some_and(|s| s.settings == settings && Arc::ptr_eq(&s.engine, &engine) && !s.task.is_finished()) { return Ok(()); }
    finish(session.take());
    if !settings.enable { return Ok(()); }
    let rt = crate::jni::tokio_runtime().ok_or("TUN runtime is unavailable")?;
    let adapter = Adapter::create(&settings).map_err(|e| e.to_string())?;
    let snapshot = network_command(json!({"action": "snapshot", "exclude": adapter.index}))?;
    let bypass: Bypass = serde_json::from_str(&snapshot).map_err(|e| format!("TUN default interface: {e}"))?;
    if bypass.ipv4 == 0 { return Err("Windows TUN requires a connected IPv4 network".into()); }
    *BYPASS.write().unwrap() = Some(bypass);
    let cancel = Arc::new(Notify::new());
    let config = TunConfig {
        options: TunOptions { mtu: settings.mtu, ..Default::default() },
        ..Default::default()
    };
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let task = rt.spawn(super::runtime::run(
        TunDevice::new(Device(adapter.clone()), settings.mtu), config, engine.clone(),
        Arc::new(Notify::new()), cancel.clone(), Some(ready_tx),
    ));
    let next = Session { settings: settings.clone(), engine, cancel, task, _adapter: adapter.clone() };
    let ready = rt.block_on(async { tokio::time::timeout(Duration::from_secs(2), ready_rx).await });
    if !matches!(ready, Ok(Ok(()))) {
        finish(Some(next));
        return Err("Windows TUN packet reader failed to start".into());
    }
    if let Err(error) = network_command(json!({
        "action": "configure", "index": adapter.index, "ipv6": settings.ipv6,
        "mtu": settings.mtu,
        "addresses": settings.addresses().iter().map(ToString::to_string).collect::<Vec<_>>(),
        "routes": settings.routes().iter().map(ToString::to_string).collect::<Vec<_>>()
    })) {
        finish(Some(next));
        return Err(error);
    }
    crate::jni::emit_log_event(&format!("[rust-core] Windows TUN ready: {} (ifIndex={})", settings.device, adapter.index));
    unsafe { DnsFlushResolverCache(); }
    *session = Some(next);
    Ok(())
}

fn finish(previous: Option<Session>) {
    if let Some(previous) = previous {
        previous.cancel.notify_one();
        if let Some(rt) = crate::jni::tokio_runtime() {
            let mut task = previous.task;
            rt.block_on(async {
                if tokio::time::timeout(Duration::from_secs(3), &mut task).await.is_err() {
                    task.abort();
                    let _ = task.await;
                }
            });
        }
        drop(previous._adapter);
        unsafe { DnsFlushResolverCache(); }
    }
    *BYPASS.write().unwrap() = None;
}

pub fn stop() { finish(SESSION.lock().unwrap().take()); }
