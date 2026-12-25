//! Linux TUN inbound: device creation, interface setup and policy routing.
//!
//! Android hands the kernel a VpnService descriptor and the App owns the
//! routes. On Linux nobody does, so the kernel creates `/dev/net/tun`, assigns
//! the addresses, and steers traffic with rules in a private table — the
//! machine's own routing table is never edited, and every rule, route and
//! address added here is removed again on stop.
//!
//! Dialed sockets carry [`mark`] so the kernel's own traffic bypasses that
//! table; without it every outbound connection would be routed back into the
//! TUN device it was opened for.

use std::fs::{File, OpenOptions};
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::config::TunSection;
use crate::tunnel::Engine;
use crate::tun::{device_from_fd, TunConfig, TunOptions};

/// Private routing table. 2022 is mihomo's default and keeps these routes out
/// of the table the rest of the machine reads.
pub const ROUTE_TABLE: u32 = 2022;
/// Priority of the kernel's own (marked) traffic.
const BYPASS_PRIORITY: u32 = 8990;
/// First priority for destinations kept off the TUN.
const EXCLUDE_PRIORITY: u32 = 8991;
/// First priority for interface capture rules.
const CAPTURE_PRIORITY: u32 = 9000;

/// Address assigned to the device. smoltcp answers as the peer, so this only
/// has to be a range that cannot collide with a real LAN.
const DEVICE_ADDRESS: &str = "198.18.0.1/16";
const DEVICE_SUBNET: &str = "198.18.0.0/16";

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

static MARK: AtomicU32 = AtomicU32::new(0);

/// Socket mark that keeps the kernel's dials out of the TUN routes. Zero while
/// no TUN is running, which makes `protect_fd` a no-op.
pub fn mark() -> u32 {
    MARK.load(Ordering::Relaxed)
}

struct Interface {
    name: String,
    rules: Vec<u32>,
    file: File,
}

impl Drop for Interface {
    fn drop(&mut self) {
        // Rules first: they point at a table that is about to be flushed.
        for priority in self.rules.drain(..).rev() {
            let _ = run_ip(&["rule", "del", "priority", priority.to_string().as_str()]);
        }
        let _ = run_ip(&["route", "flush", "table", ROUTE_TABLE.to_string().as_str()]);
        let _ = run_ip(&["addr", "del", DEVICE_ADDRESS, "dev", self.name.as_str()]);
    }
}

fn run_ip(args: &[&str]) -> io::Result<()> {
    let output = Command::new("ip")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(io::Error::new(
        io::ErrorKind::Other,
        format!("ip {}: {}", args.join(" "), detail),
    ))
}

fn open_device(name: &str) -> io::Result<File> {
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= request.ifr_name.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN interface name",
        ));
    }
    for (slot, byte) in request.ifr_name.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut request) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // The runtime loop polls the device from a tokio task; a blocking read
    // would park that worker and stall the whole stack.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL, 0);
        if flags < 0 || libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(file)
}

fn is_ipv4(network: &str) -> bool {
    network
        .split('/')
        .next()
        .and_then(|address| address.parse::<IpAddr>().ok())
        .map(|address| address.is_ipv4())
        .unwrap_or(false)
}

fn add_rule(interface: &mut Interface, priority: u32, selector: &[&str]) -> io::Result<()> {
    let priority_text = priority.to_string();
    let mut args = vec!["rule", "add", "priority", priority_text.as_str()];
    args.extend_from_slice(selector);
    run_ip(&args)?;
    interface.rules.push(priority);
    Ok(())
}

fn create(section: &TunSection) -> io::Result<Interface> {
    let name = section
        .interface_name
        .clone()
        .unwrap_or_else(|| "skyward".to_string());
    let mtu = section.mtu.unwrap_or(9000).to_string();
    let file = open_device(&name)?;
    let mut interface = Interface {
        name,
        rules: Vec::new(),
        file,
    };

    run_ip(&["addr", "replace", DEVICE_ADDRESS, "dev", interface.name.as_str()])?;
    run_ip(&["link", "set", "dev", interface.name.as_str(), "up", "mtu", mtu.as_str()])?;

    let mark = mark().to_string();
    add_rule(
        &mut interface,
        BYPASS_PRIORITY,
        &["fwmark", mark.as_str(), "lookup", "main"],
    )?;

    let mut priority = EXCLUDE_PRIORITY;
    let mut excluded = vec![
        DEVICE_SUBNET.to_string(),
        "127.0.0.0/8".to_string(),
        "169.254.0.0/16".to_string(),
        "224.0.0.0/4".to_string(),
    ];
    excluded.extend(section.route_exclude_address.iter().cloned());
    // The stack is IPv4-only, and a v6 prefix handed to `ip rule` without
    // `-6` aborts the whole setup — skip those entries instead of failing.
    excluded.retain(|network| is_ipv4(network));
    for network in excluded {
        add_rule(
            &mut interface,
            priority,
            &["to", network.as_str(), "lookup", "main"],
        )?;
        priority += 1;
    }

    let table = ROUTE_TABLE.to_string();
    let routes = if section.route_address.is_empty() {
        vec!["0.0.0.0/0".to_string()]
    } else {
        section.route_address.clone()
    };
    for network in routes.into_iter().filter(|network| is_ipv4(network)) {
        run_ip(&[
            "route",
            "replace",
            network.as_str(),
            "dev",
            interface.name.as_str(),
            "table",
            table.as_str(),
        ])?;
    }

    // Capture last: a rule that points at an empty table would black-hole the
    // host for as long as the setup takes.
    priority = CAPTURE_PRIORITY;
    if section.include_interface.is_empty() {
        add_rule(&mut interface, priority, &["lookup", table.as_str()])?;
    } else {
        for source in &section.include_interface {
            add_rule(
                &mut interface,
                priority,
                &["iif", source.as_str(), "lookup", table.as_str()],
            )?;
            priority += 1;
        }
    }
    Ok(interface)
}

struct Running {
    section: TunSection,
    interface: Interface,
    cancel: Arc<Notify>,
    task: JoinHandle<()>,
}

fn slot() -> &'static Mutex<Option<Running>> {
    static RUNNING: OnceLock<Mutex<Option<Running>>> = OnceLock::new();
    RUNNING.get_or_init(|| Mutex::new(None))
}

fn spawn_runtime(
    interface: &Interface,
    section: &TunSection,
    engine: Arc<Engine>,
) -> io::Result<(Arc<Notify>, JoinHandle<()>)> {
    let duplicated = unsafe { libc::dup(interface.file.as_raw_fd()) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicated) };
    let mtu = section.mtu.unwrap_or(9000);
    let device = device_from_fd(owned.as_raw_fd(), mtu)?;
    let config = TunConfig {
        stack: section
            .stack
            .clone()
            .unwrap_or_else(|| "gvisor".to_string()),
        addresses: vec![DEVICE_ADDRESS.to_string()],
        dns: section.dns_hijack.clone(),
        options: TunOptions {
            mtu,
            gso: false,
            congestion_controller: String::new(),
        },
    };
    let cancel = Arc::new(Notify::new());
    let stop = cancel.clone();
    let wake = Arc::new(Notify::new());
    let task = tokio::spawn(async move {
        crate::tun::runtime::run(device, config, engine, wake, stop, None).await;
    });
    Ok((cancel, task))
}

async fn shut_down(running: Running) {
    running.cancel.notify_waiters();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), running.task).await;
    drop(running.interface);
}

/// Create the device, install the routes and start the stack.
pub async fn start(section: &TunSection, engine: Arc<Engine>) -> io::Result<()> {
    stop().await;
    MARK.store(ROUTE_TABLE, Ordering::Relaxed);
    let interface = match create(section) {
        Ok(interface) => interface,
        Err(error) => {
            MARK.store(0, Ordering::Relaxed);
            return Err(error);
        }
    };
    let (cancel, task) = match spawn_runtime(&interface, section, engine) {
        Ok(spawned) => spawned,
        Err(error) => {
            drop(interface);
            MARK.store(0, Ordering::Relaxed);
            return Err(error);
        }
    };
    tracing::info!("TUN {} up, table {}", interface.name, ROUTE_TABLE);
    *slot().lock().unwrap() = Some(Running {
        section: section.clone(),
        interface,
        cancel,
        task,
    });
    Ok(())
}

/// Rebuild the engine the stack dials through after a config reload. The
/// device, its addresses and the routes stay as they are.
pub async fn restart(engine: Arc<Engine>) {
    let previous = slot().lock().unwrap().take();
    let Some(previous) = previous else {
        return;
    };
    let section = previous.section.clone();
    shut_down(previous).await;
    MARK.store(ROUTE_TABLE, Ordering::Relaxed);
    let interface = match create(&section) {
        Ok(interface) => interface,
        Err(error) => {
            tracing::error!("TUN restart failed: {}", error);
            MARK.store(0, Ordering::Relaxed);
            return;
        }
    };
    match spawn_runtime(&interface, &section, engine) {
        Ok((cancel, task)) => {
            *slot().lock().unwrap() = Some(Running {
                section,
                interface,
                cancel,
                task,
            });
        }
        Err(error) => {
            tracing::error!("TUN restart failed: {}", error);
            drop(interface);
            MARK.store(0, Ordering::Relaxed);
        }
    }
}

pub async fn stop() {
    let running = slot().lock().unwrap().take();
    if let Some(running) = running {
        shut_down(running).await;
    }
    MARK.store(0, Ordering::Relaxed);
}
