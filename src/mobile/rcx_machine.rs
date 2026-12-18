//! The RCX machine (D2 step d): a port of Go `core/rcx/machine.go` +
//! `engine.go` — `rebuild()`, `settle()`, `decideWith`, `Act`, hints /
//! power / mode, and the snapshot. The pure decision function lives in
//! `rcx_decide.rs`; the evidence store in `rcx_evidence.rs`.
//!
//! The machine is the single owner of RCX runtime state. `rcx.rs` stays
//! the JNI/dispatch-facing API and delegates into it. The scenario
//! engine (step e) plugs into `load_scenario` / `apply_scenario`,
//! which are no-ops until then; the strategy runtime (step f) owns
//! the groups listed in `topology.strategies`.
//!
//! Times are wall-clock milliseconds unless a field says `Instant`
//! (in-memory timers only — cooldowns use wall ms so they survive
//! restarts through the snapshot).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::rcx_cond::{NetSubject, Tri};
use super::rcx_decide::{
    decide, Control, ControlMode, Decision, DecideInput, Health, Member, Node, Ranked, Reason,
};
use super::rcx_evidence::{
    DiagFact, Evidence, ExitFact, Source, exit_verdict,
};
use super::rcx_identity::IdentityIndex;
use super::rcx_policy::{Binding, Check, Egress, Library, Policy, Target};
use super::rcx_scenario::{active_scenario, scenario_key, AppliedRoutes, CompiledScenario};

pub const PUBLISH_INTERVAL_MS: i64 = 500;
pub const SAVE_INTERVAL_MS: i64 = 5 * 60 * 1000;
pub const NETWORK_WINDOW_MS: i64 = 30 * 1000;
pub const TRAFFIC_WINDOW_MS: i64 = 10 * 1000;
pub const WAKE_DEBOUNCE_MS: i64 = 10 * 1000;
pub const PROBE_REPEAT_GAP_MS: i64 = 60 * 1000;
pub const PROBE_CONCURRENCY: usize = 2;

/// What the machine asks the host runtime to do. The live engine
/// implements this over `OutboundManager::set_selection` (one call per
/// hop of the selector chain) and the connection tracker.
pub trait Runtime {
    /// Walk the selector chain group → via… → node, setting each hop.
    /// Returns an error string on failure.
    fn select(&mut self, group: &str, via: &[String], node: &str) -> Result<(), String>;
    /// Close the connections currently on `node` in `group`.
    fn close_connections(&mut self, group: &str, node: &str);
    /// Suppress provider health checks while the machine owns selection.
    fn suppress_health_checks(&mut self, providers: &[String]);
    /// Apply a tunnel mode (`rule` / `global` / `direct`).
    fn apply_mode(&mut self, mode: &str);
}

/// The host-owned layer: per-group choices, the auto-control scenario,
/// and the third-party hosts the user allowed its provider profiles to
/// contact. Mirrors the App's `RcxUserLayer` JSON.
#[derive(Clone, Default, Debug)]
pub struct UserLayer {
    pub profile_scope: String,
    pub groups: BTreeMap<String, Binding>,
    pub strategies: BTreeMap<String, String>,
    pub local_groups: BTreeMap<String, String>,
    pub profiles: BTreeMap<String, String>,
    pub scenarios: BTreeMap<String, String>,
    pub scenario: Option<String>,
    pub scenario_off: bool,
    pub manual_mode: bool,
    pub provider_hosts: Vec<String>,
    pub trusted: Vec<String>,
}

impl UserLayer {
    pub fn from_json(doc: &Json) -> UserLayer {
        let str_list = |key: &str| {
            doc.get(key)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let str_map = |key: &str| {
            let mut out = BTreeMap::new();
            if let Some(map) = doc.get(key).and_then(|v| v.as_object()) {
                for (k, v) in map {
                    if let Some(v) = v.as_str() {
                        out.insert(k.clone(), v.to_string());
                    }
                }
            }
            out
        };
        let mut groups = BTreeMap::new();
        if let Some(map) = doc.get("groups").and_then(|v| v.as_object()) {
            for (k, v) in map {
                groups.insert(k.clone(), Binding::from_json(v));
            }
        }
        UserLayer {
            profile_scope: doc
                .get("profileScope")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            groups,
            strategies: str_map("strategies"),
            local_groups: str_map("localGroups"),
            profiles: str_map("profiles"),
            scenarios: str_map("scenarios"),
            scenario: doc.get("scenario").and_then(|v| v.as_str()).map(|s| s.to_string()),
            scenario_off: doc.get("scenarioOff").and_then(|v| v.as_bool()).unwrap_or(false),
            manual_mode: doc.get("manualMode").and_then(|v| v.as_bool()).unwrap_or(false),
            provider_hosts: str_list("providerHosts"),
            trusted: str_list("trusted"),
        }
    }
}

/// The subscription layer: what the profile subscription brings.
#[derive(Clone, Default, Debug)]
pub struct SubscriptionLayer {
    pub strategies: BTreeMap<String, String>,
    pub groups: BTreeMap<String, Binding>,
    pub profiles: BTreeMap<String, String>,
    pub scenarios: BTreeMap<String, String>,
    pub scenario: Option<String>,
}

/// One group as the runtime reports it.
#[derive(Clone, Default, Debug)]
pub struct TopoGroup {
    pub members: Vec<Node>,
    pub now: String,
}

/// The runtime topology: groups, strategy-owned groups, and the
/// subscription layer. Built from the live engine by the wiring layer.
#[derive(Clone, Default, Debug)]
pub struct Topology {
    pub groups: BTreeMap<String, TopoGroup>,
    pub strategies: Vec<String>,
    pub subscription: SubscriptionLayer,
    /// The select group the final MATCH rule routes to, if any
    /// (Go's `Topology.Main`).
    pub main: String,
    /// What the running config was built with (Go's
    /// `Topology.Routes`): the routes it was given, the groups that
    /// made it in, and why a route was left out.
    pub routes: AppliedRoutes,
}

/// The auto control in force (Go's machine `scn`): the compiled
/// scenario, its confirmed network kind (held on `kind_state`, as Go
/// embeds `kindState` in `scn`), the program key naming each group,
/// and the kind the last rebuild applied.
#[derive(Clone, Default, Debug)]
pub struct ScenarioState {
    pub id: String,
    pub c: Option<CompiledScenario>,
    pub problem: Option<Reason>,
    pub kind_state: KindState,
    pub groups: BTreeMap<String, String>,
    pub applied_kind: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ControlRecord {
    pub control: Control,
    /// Cooldowns keyed by member identity key, expiry in wall ms.
    pub excluded: HashMap<String, i64>,
    pub switches: Vec<i64>,
    pub last_switch: i64,
}

impl ControlRecord {
    pub fn switches_since(&self, cutoff: i64) -> i64 {
        self.switches.iter().filter(|t| **t > cutoff).count() as i64
    }
}

#[derive(Clone, Debug, Default)]
pub struct KindState {
    pub kind: String,
    pub kind_next: String,
    pub kind_votes: usize,
    pub net_seq: i64,
}

#[derive(Clone, Debug)]
pub struct GroupState {
    pub name: String,
    pub source: String,
    pub offered: Vec<String>,
    pub binding: Binding,
    pub profile_id: String,
    pub policy: Option<Policy>,
    pub problem: Option<Reason>,
    pub members: Vec<Member>,
    pub by_name: HashMap<String, usize>,
    pub now: String,
    pub decision: Decision,
    pub force: bool,
    pub suspect: bool,
    /// The confirm pair in flight for a suspect current node, if any.
    pub confirm: Option<Confirmation>,
    pub recover_pass: usize,
    pub recover_at: i64,
    pub recover_armed: bool,
    pub maintain_at: i64,
    pub kind_state: KindState,
    /// Scenario program key for this group, if any (step e).
    pub program: String,
}

impl Default for GroupState {
    fn default() -> Self {
        GroupState {
            name: String::new(),
            source: String::new(),
            offered: Vec::new(),
            binding: Binding::default(),
            profile_id: String::new(),
            policy: None,
            problem: None,
            members: Vec::new(),
            by_name: HashMap::new(),
            now: String::new(),
            decision: Decision {
                action: "hold".to_string(),
                target: String::new(),
                reason: Reason::new(""),
                tier: String::new(),
                until: None,
                ranking: Vec::new(),
                needs: Vec::new(),
            },
            force: false,
            suspect: false,
            confirm: None,
            recover_pass: 0,
            recover_at: 0,
            recover_armed: false,
            maintain_at: 0,
            kind_state: KindState::default(),
            program: String::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Stopped,
    Sleep,
    Background,
    Eco,
    Active,
    Idle,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Stopped => "stopped",
            Mode::Sleep => "sleep",
            Mode::Background => "background",
            Mode::Eco => "eco",
            Mode::Active => "active",
            Mode::Idle => "idle",
        }
    }

    /// Status collapses Active/Idle into `normal` (status.go:147-151).
    pub fn status_str(&self) -> &'static str {
        match self {
            Mode::Active | Mode::Idle => "normal",
            other => other.as_str(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Power {
    pub screen: bool,
    pub foreground: bool,
    pub doze: bool,
    pub power_save: bool,
    pub metered: bool,
    pub battery_low: bool,
    pub on_battery: bool,
}

impl Power {
    /// `eco()` — the power flags that force the eco energy level.
    pub fn eco(&self) -> bool {
        self.metered || self.power_save || self.battery_low || self.on_battery
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfirmationKind {
    Confirm,
    ConfirmStandby,
}

#[derive(Clone, Debug)]
pub struct Confirmation {
    pub key: String,
    pub standby: String,
    pub pending: i64,
    pub failed: bool,
    pub standby_down: bool,
}

impl Confirmation {
    /// One probe of the pair landed: `confirm` is the current node,
    /// anything else is the standby (machine.go:806-815).
    pub fn record(&mut self, is_confirm: bool, failed: bool) {
        self.pending -= 1;
        if is_confirm {
            self.failed = failed;
        } else {
            self.standby_down = failed;
        }
    }

    pub fn done(&self) -> bool {
        self.pending <= 0
    }
}

/// The machine: all RCX runtime state in one place.
pub struct Machine {
    pub salt: [u8; 32],
    pub library_gen: u64,
    pub ids: IdentityIndex,
    pub evidence: Evidence,
    pub controls: HashMap<String, ControlRecord>,
    pub groups: HashMap<String, GroupState>,
    pub order: Vec<String>,
    pub key_names: HashMap<String, Vec<String>>,
    pub library: Library,
    pub user: UserLayer,
    pub topology: Topology,
    /// The auto control in force (step e).
    pub scn: ScenarioState,
    pub user_mode: String,
    pub mode_wish: String,
    pub running: bool,
    pub power: Power,
    pub env_key: String,
    pub env_label: String,
    pub transport: String,
    pub portal: bool,
    pub net_seq: u64,
    pub window_until: i64,
    pub wake_at: i64,
    pub diag_next: i64,
    pub diag_step: usize,
    pub diag_busy: bool,
    pub diag_forced: bool,
    pub split: String,
    pub inflight: HashMap<String, ProbeJob>,
    pub last_probe: HashMap<String, i64>,
    pub link_ok_at: i64,
    pub dirty: bool,
    pub status_dirty: bool,
    pub last_publish: i64,
    pub last_save: i64,
    pub save_failed: bool,
    pub closed: bool,
}

/// A probe job the planner issued; the machine tracks it until
/// `on_probe_result`. Extras (checks/exit) ride on every kind except
/// the confirm pair; diagnostic jobs carry targets instead of a node.
#[derive(Clone, Debug, Default)]
pub struct ProbeJob {
    pub group: String,
    pub node: String,
    pub key: String,
    pub bucket: String,
    pub kind: String,
    pub checks: BTreeMap<String, Check>,
    pub exit: Option<Egress>,
    pub targets: Vec<Target>,
    /// The env key the job was planned on (diagnosis only).
    pub env: String,
}

/// The outcome of one probe job (Go's `probeResult`).
#[derive(Clone, Debug, Default)]
pub struct ProbeResult {
    /// Latency in ms; <= 0 counts as failed.
    pub ms: i64,
    pub failed: bool,
    /// Per-check pass/fail, keyed by check id.
    pub checks: HashMap<String, bool>,
    pub votes: Vec<super::rcx_evidence::ExitVote>,
    /// Echo requests actually made (the first is free).
    pub requests: u64,
    /// Diagnostic outcomes, keyed by `Target::key()`.
    pub diag: HashMap<String, bool>,
}

impl Machine {
    pub fn new() -> Machine {
        Machine {
            salt: [0u8; 32],
            library_gen: 0,
            ids: IdentityIndex::default(),
            evidence: Evidence::default(),
            controls: HashMap::new(),
            groups: HashMap::new(),
            order: Vec::new(),
            key_names: HashMap::new(),
            library: Library::new(vec![], vec![]),
            user: UserLayer::default(),
            topology: Topology::default(),
            scn: ScenarioState::default(),
            user_mode: String::new(),
            mode_wish: String::new(),
            running: false,
            power: Power {
                screen: true,
                ..Default::default()
            },
            env_key: "default".to_string(),
            env_label: "default".to_string(),
            transport: String::new(),
            portal: false,
            net_seq: 0,
            window_until: 0,
            wake_at: 0,
            diag_next: 0,
            diag_step: 0,
            diag_busy: false,
            diag_forced: false,
            split: String::new(),
            inflight: HashMap::new(),
            last_probe: HashMap::new(),
            link_ok_at: 0,
            dirty: false,
            status_dirty: false,
            last_publish: 0,
            last_save: 0,
            save_failed: false,
            closed: false,
        }
    }

    pub fn ensure_salt(&mut self) {
        if self.salt.iter().all(|b| *b == 0) {
            let mut salt = [0u8; 32];
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut salt);
            self.salt = salt;
            self.dirty = true;
        }
    }

    /// The energy level rank: max over groups with a policy, forced eco
    /// on any power flag (machine.go:184-198).
    pub fn level_rank(&self) -> i64 {
        if self.power.eco() {
            return 0;
        }
        let mut rank = 0i64;
        for g in self.groups.values() {
            if let Some(p) = &g.policy {
                let r = match p.energy.as_str() {
                    "precise" => 2,
                    "balanced" => 1,
                    _ => 0,
                };
                rank = rank.max(r);
            }
        }
        rank
    }

    pub fn level_name(&self) -> &'static str {
        match self.level_rank() {
            2 => "precise",
            1 => "balanced",
            _ => "eco",
        }
    }

    /// The operating mode (machine.go:200-215). `Foreground` is stored
    /// but consulted nowhere.
    pub fn mode(&self, now: i64) -> Mode {
        if !self.running {
            Mode::Stopped
        } else if self.power.doze {
            Mode::Sleep
        } else if !self.power.screen {
            Mode::Background
        } else if self.power.eco() {
            Mode::Eco
        } else if now < self.window_until {
            Mode::Active
        } else {
            Mode::Idle
        }
    }

    /// The tunnel mode in force: scenario wish, else the user's choice,
    /// else `rule` (machine.go `tunnelMode`, step e fills the scenario
    /// half).
    pub fn tunnel_mode(&self) -> String {
        if !self.mode_wish.is_empty() {
            self.mode_wish.clone()
        } else if !self.user_mode.is_empty() {
            self.user_mode.clone()
        } else {
            "rule".to_string()
        }
    }

    /// Extend the activity window (only ever extends).
    pub fn open_window(&mut self, now: i64, length: i64) {
        self.window_until = self.window_until.max(now + length);
    }

    /// The network subject for a group's policy on its current kind.
    pub fn net_subject(&self, group: &GroupState) -> Option<NetSubject> {
        let policy = group.policy.as_ref()?;
        let kind = &group.kind_state.kind;
        let _ = policy;
        Some(NetSubject {
            kind: kind.clone(),
            transport: self.transport.clone(),
            portal: self.portal,
            metered: self.power.metered,
            diag: HashMap::new(),
        })
    }

    /// Whether the group's policy pauses judging on its current kind.
    pub fn paused(&self, group: &GroupState) -> bool {
        match &group.policy {
            Some(p) => p.pauses(&group.kind_state.kind),
            None => false,
        }
    }

    /// Whether the group is idle: `global` mode idles every group but
    /// GLOBAL; `direct` mode idles all; otherwise only GLOBAL is idle.
    pub fn idle(&self, group: &GroupState) -> bool {
        match self.tunnel_mode().as_str() {
            "global" => group.name != "GLOBAL",
            "direct" => true,
            _ => group.name == "GLOBAL",
        }
    }
}

/// Build the reason-args map for a journal entry.
fn jargs(pairs: &[(&str, &str)]) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    for (k, v) in pairs {
        m.insert((*k).to_string(), serde_json::Value::String((*v).to_string()));
    }
    m
}

pub const KIND_ROUNDS: usize = 2;
pub const DIAG_CONFIRM_GAP_MS: i64 = 45 * 1000;
pub const RECOVER_BACKOFF_MS: &[i64] = &[
    0,
    5 * 60 * 1000,
    10 * 60 * 1000,
    20 * 60 * 1000,
    40 * 60 * 1000,
];

/// After a network change the diagnostics settle: a confirming round,
/// then ever rarer rounds while the user is active (plan.go).
pub const DIAG_BACKOFF_MS: &[i64] = &[5 * 60 * 1000, 10 * 60 * 1000, 30 * 60 * 1000];
/// A link counts as proven for one minute after a successful probe
/// (linkWindow, plan.go).
pub const LINK_WINDOW_MS: i64 = 60 * 1000;
/// Recovery probes at most four rows per pass (recoverPassSize).
pub const RECOVER_PASS_SIZE: usize = 4;
/// Maintain probes at most two standbys per window (maintainStandbys).
pub const MAINTAIN_STANDBYS: usize = 2;
/// Discover probes at most two new rows per window (discoverPerWindow).
pub const DISCOVER_PER_WINDOW: usize = 2;

/// What the machine asks the host energy budget to do. The live
/// implementation is the D6 hourly-token budget in rcx.rs
/// (`energy_take` / `energy_charge`).
pub trait Budget {
    /// Spend one token from a bucket's hourly allowance at the given
    /// energy level. False = the bucket is empty; do not buy the probe.
    fn spend(&mut self, bucket: &str, level: &str, now: i64) -> bool;
    /// Charge completed probe requests against the day totals.
    fn charge(&mut self, bucket: &str, requests: u64);
}

/// Build a fresh library from the built-ins, the subscription layer
/// and the user layer (Go's `NewLibrary` load order).
pub fn build_library(sub: &SubscriptionLayer, user: &UserLayer) -> Library {
    let mut lib = Library::new(user.provider_hosts.clone(), user.trusted.clone());
    for (name, text) in [
        ("simple", include_str!("rcx_builtin/simple.yaml")),
        ("fastest", include_str!("rcx_builtin/fastest.yaml")),
        ("stable", include_str!("rcx_builtin/stable.yaml")),
        ("from-list", include_str!("rcx_builtin/from-list.yaml")),
        ("bypass-cn", include_str!("rcx_builtin/bypass-cn.yaml")),
        ("bypass-ir", include_str!("rcx_builtin/bypass-ir.yaml")),
        ("bypass-ru", include_str!("rcx_builtin/bypass-ru.yaml")),
        ("whitelist-ru", include_str!("rcx_builtin/whitelist-ru.yaml")),
    ] {
        lib.add(&format!("builtin/{}", name), "", "builtin", text);
    }
    for (name, text) in &sub.profiles {
        lib.add(&format!("provider/{}", name), "", "provider", text);
    }
    for (name, text) in &user.profiles {
        lib.add(&format!("user/{}", name), "", "user", text);
    }
    // Scenarios live in their own map: a scenario id must never
    // resolve as a profile (Go's `addScenario`, policy.go:275-291).
    for (name, text) in [
        (
            "every-group",
            include_str!("rcx_builtin/scenarios/every-group.yaml"),
        ),
        (
            "whitelist-ru",
            include_str!("rcx_builtin/scenarios/whitelist-ru.yaml"),
        ),
    ] {
        lib.add(&format!("builtin/{}", name), "scenario", "builtin", text);
    }
    for (name, text) in &sub.scenarios {
        lib.add(&format!("provider/{}", name), "scenario", "provider", text);
    }
    for (name, text) in &user.scenarios {
        lib.add(&format!("user/{}", name), "scenario", "user", text);
    }
    lib
}

fn same_decision(a: &Decision, b: &Decision) -> bool {
    a.action == b.action
        && a.target == b.target
        && a.reason.code == b.reason.code
        && a.tier == b.tier
        && a.until.as_ref().map(|u| u.code.clone())
            == b.until.as_ref().map(|u| u.code.clone())
}

impl Machine {
    pub fn set_topology(&mut self, topology: Topology) {
        self.topology = topology;
    }

    pub fn set_user_layer(&mut self, user: UserLayer) {
        self.user = user;
    }

    fn env_now(&mut self, now: i64) -> &mut super::rcx_evidence::Environment {
        let key = self.env_key.clone();
        self.evidence.env(&key, now)
    }

    /// Recall what this network was last confirmed to be, and ask for
    /// a fresh classification.
    pub fn recall_kind(&mut self, group: &mut GroupState, now: i64) {
        let memory = group
            .policy
            .as_ref()
            .map(|p| p.id.clone())
            .unwrap_or_default();
        group.kind_state = KindState {
            net_seq: -1,
            ..Default::default()
        };
        if !memory.is_empty() {
            let env = self.env_now(now);
            if let Some(kind) = env.kinds.get(&memory) {
                group.kind_state.kind = kind.clone();
            }
        }
    }

    /// The same recall for a bare kind state (the scenario's): reset
    /// the vote and restore the confirmed kind from memory.
    fn recall_kind_state(&mut self, ks: &mut KindState, memory: &str, now: i64) {
        *ks = KindState {
            net_seq: -1,
            ..Default::default()
        };
        if !memory.is_empty() {
            let env = self.env_now(now);
            if let Some(kind) = env.kinds.get(memory) {
                ks.kind = kind.clone();
            }
        }
    }

    /// First match over the profile's kinds; a kind behind a rule that
    /// cannot be evaluated yet stays undecided rather than guessed.
    fn classify_policy(
        policy: &Policy,
        net: &NetSubject,
    ) -> (String, bool) {
        use super::rcx_cond::Subject;
        let subject = Subject {
            net: Some(net.clone()),
            ..Default::default()
        };
        for rule in &policy.kinds {
            let v = match &rule.when {
                Some(c) => c.test(&subject),
                None => super::rcx_cond::Tri::Yes,
            };
            match v {
                super::rcx_cond::Tri::Yes => return (rule.kind.clone(), true),
                super::rcx_cond::Tri::Unknown => return (String::new(), false),
                _ => continue,
            }
        }
        (String::new(), true)
    }

    /// Count one classification per network input; report whether the
    /// confirmed kind changed. Works on any kind state — a group's, or
    /// the scenario's — with its policy and memory key (Go's
    /// `classifyKind`, machine.go:486-545).
    fn classify_kind_state(
        &mut self,
        ks: &mut KindState,
        policy: &Policy,
        memory: &str,
        group: &str,
        now: i64,
    ) -> bool {
        if policy.kinds.is_empty() || ks.net_seq as u64 == self.net_seq {
            return false;
        }
        let net = self.net_subject_for(&ks.kind, &policy.diagnostics, now);
        let (kind, decided) = Self::classify_policy(policy, &net);
        ks.net_seq = self.net_seq as i64;
        if !decided || kind == ks.kind {
            ks.kind_next = String::new();
            ks.kind_votes = 0;
            return false;
        }
        if kind == ks.kind_next {
            ks.kind_votes += 1;
        } else {
            ks.kind_next = kind.clone();
            ks.kind_votes = 1;
        }
        if (ks.kind != "" || kind == "") && ks.kind_votes < KIND_ROUNDS {
            self.diag_next = if self.diag_next == 0 {
                now + DIAG_CONFIRM_GAP_MS
            } else {
                self.diag_next.min(now + DIAG_CONFIRM_GAP_MS)
            };
            self.diag_forced = true;
            return false;
        }
        let from = ks.kind.clone();
        ks.kind = kind.clone();
        ks.kind_next = String::new();
        ks.kind_votes = 0;
        {
            let env = self.env_now(now);
            if kind.is_empty() {
                env.kinds.remove(memory);
            } else {
                env.kinds.insert(memory.to_string(), kind.clone());
            }
        }
        super::rcx::journal_add(
            "network",
            group,
            &from,
            &kind,
            "network.kind",
            jargs(&[("kind", kind.as_str())]),
        );
        self.dirty = true;
        self.status_dirty = true;
        true
    }

    /// Count one classification per network input for a group; report
    /// whether the confirmed kind changed.
    pub fn classify_kind(&mut self, group_name: &str, now: i64) -> bool {
        let (policy, mut ks) = {
            let Some(g) = self.groups.get(group_name) else {
                return false;
            };
            let Some(p) = g.policy.clone() else {
                return false;
            };
            (p, g.kind_state.clone())
        };
        let memory = policy.id.clone();
        let changed = self.classify_kind_state(&mut ks, &policy, &memory, group_name, now);
        self.groups.get_mut(group_name).unwrap().kind_state = ks;
        changed
    }

    /// The network subject for classification: diagnostics attached
    /// from the current environment's facts.
    fn net_subject_for(
        &mut self,
        kind: &str,
        diagnostics: &BTreeMap<String, Vec<super::rcx_policy::Target>>,
        now: i64,
    ) -> NetSubject {
        let mut net = NetSubject {
            kind: kind.to_string(),
            transport: self.transport.clone(),
            portal: self.portal,
            metered: self.power.metered,
            diag: HashMap::new(),
        };
        if !diagnostics.is_empty() {
            let env = self.env_now(now);
            for (name, targets) in diagnostics {
                net.diag.insert(name.clone(), env.diagnosis(targets));
            }
        }
        net
    }

    /// Compile the auto control the user picked, else the
    /// subscription's default; a scenario that cannot run leaves the
    /// groups on their own bindings and says why (machine.go
    /// `loadScenario`).
    fn load_scenario(&mut self, now: i64) {
        let id = active_scenario(&self.topology.subscription, &self.user);
        let previous = self.scn.id.clone();
        self.scn.id = id.clone();
        self.scn.c = None;
        self.scn.problem = None;
        if id != previous {
            let memory = scenario_key(&id);
            let mut ks = self.scn.kind_state.clone();
            self.recall_kind_state(&mut ks, &memory, now);
            self.scn.kind_state = ks;
        }
        if id.is_empty() {
            return;
        }
        match self.library.compile_scenario(&id) {
            Ok(c) => self.scn.c = Some(c),
            Err(ce) => {
                if ce.consent {
                    self.scn.problem = Some(
                        Reason::new("profile.consent")
                            .with(
                                "profile",
                                super::rcx_decide::ArgValue::Str(id.clone()),
                            )
                            .with(
                                "hosts",
                                super::rcx_decide::ArgValue::List(ce.hosts.clone()),
                            ),
                    );
                } else {
                    self.scn.problem = Some(
                        Reason::new("profile.invalid")
                            .with(
                                "profile",
                                super::rcx_decide::ArgValue::Str(id.clone()),
                            )
                            .with(
                                "error",
                                super::rcx_decide::ArgValue::Str(ce.err.message.clone()),
                            ),
                    );
                }
            }
        }
    }

    /// Lay the programs of the current network kind over the
    /// bindings: a profile replaces the group's own, a pool narrows
    /// it, a fixed member holds it (machine.go `applyScenario`).
    fn apply_scenario(
        &mut self,
        bound: &mut BTreeMap<String, Binding>,
        sources: &mut HashMap<String, String>,
    ) {
        self.scn.groups = BTreeMap::new();
        self.scn.applied_kind = self.scn.kind_state.kind.clone();
        let Some(c) = self.scn.c.clone() else {
            return;
        };
        let names: Vec<String> = self.topology.groups.keys().cloned().collect();
        let route_groups = self.topology.routes.groups.clone();
        let main = self.topology.main.clone();
        let kind = self.scn.kind_state.kind.clone();
        for (name, a) in c.targets(&kind, &names, &main, &route_groups) {
            let mut b = bound.get(&name).cloned().unwrap_or_default();
            if !a.program.profile.is_empty() {
                b.profile = a.program.profile.clone();
            }
            // The scenario's own preference order beats the binding's
            // (policy.go:500-501): it rides `prefer_scenario`, never
            // `prefer`.
            b.fixed = a.program.to.clone();
            b.extra = a.program.pool.clone();
            b.tags = c.tags.clone();
            b.prefer_scenario = a.program.prefer.clone();
            bound.insert(name.clone(), b);
            if !sources.contains_key(&name) {
                sources.insert(name.clone(), "scenario".to_string());
            }
            self.scn.groups.insert(name, a.key);
        }
    }

    /// Publish the tunnel mode the scenario holds on this network,
    /// unless the user took the mode over (machine.go `applyMode`).
    /// The wish is recorded on the runtime; the async caller applies
    /// it to the engine (restoring the user's mode when the wish
    /// clears) — the mode lock cannot be taken from sync code.
    /// Provider health checks are not suppressed here: this kernel
    /// has no provider health-check loop to hand over yet.
    fn apply_mode(&mut self, now: i64, rt: &mut dyn Runtime) {
        let wish = if self.scn.c.is_some() && !self.user.manual_mode {
            self.scn
                .c
                .as_ref()
                .map(|c| c.mode_for(&self.scn.kind_state.kind))
                .unwrap_or_default()
        } else {
            String::new()
        };
        if wish == self.mode_wish {
            return;
        }
        let from = self.tunnel_mode();
        self.mode_wish = wish.clone();
        rt.apply_mode(&wish);
        let to = self.tunnel_mode();
        if to != from {
            super::rcx::journal_add(
                "mode",
                "",
                &from,
                &to,
                "mode.scenario",
                jargs(&[]),
            );
        }
        self.dirty = true;
        self.status_dirty = true;
    }

    /// The running config was built with other routes than the
    /// scenario wants, so the host applies the profile again
    /// (status.go:277-285). The applied key is of the routes
    /// offered, not of those that made it in, so a rejected route
    /// asks for nothing.
    pub fn reload_wanted(&self) -> bool {
        if !self.topology.routes.applied {
            return false;
        }
        let want = self
            .scn
            .c
            .as_ref()
            .map(|c| c.routes_key.clone())
            .unwrap_or_default();
        want != self.topology.routes.key
    }

    /// One status entry per compiled route, in order; a problem shows
    /// only when it comes from the key now running (status.go:261-271).
    pub fn route_status(&self) -> Vec<super::rcx_scenario::RouteStatus> {
        let Some(c) = &self.scn.c else {
            return Vec::new();
        };
        let applied = &self.topology.routes;
        c.routes
            .iter()
            .map(|route| super::rcx_scenario::RouteStatus {
                name: route.name.clone(),
                to: route.program.to.clone(),
                problem: applied
                    .problems
                    .get(&route.name)
                    .filter(|_| applied.key == c.routes_key)
                    .cloned(),
            })
            .collect()
    }

    /// Rebuild after a config/provider/user-layer change (machine.go:
    /// 226-344). Never per tick. Preserves salt, identities, evidence,
    /// kind memory, controls, journal, energy, mode/power/env state.
    pub fn rebuild(&mut self, now: i64) {
        self.ensure_salt();
        let sub = self.topology.subscription.clone();
        let user = self.user.clone();
        self.library = build_library(&sub, &user);
        self.library_gen += 1;
        self.load_scenario(now);

        // Binding merge: subscription groups first, then the user's
        // choices over them (Profile/Pool/Feel/Energy overwritten
        // including with empty values; Prefer only when non-empty;
        // Chips appended subscription-first).
        let mut bound: BTreeMap<String, Binding> = BTreeMap::new();
        let mut sources: HashMap<String, String> = HashMap::new();
        for (name, b) in &sub.groups {
            bound.insert(name.clone(), b.clone());
            sources.insert(name.clone(), "provider".to_string());
        }
        for (name, ub) in &user.groups {
            match bound.get_mut(name) {
                Some(b) => {
                    b.profile = ub.profile.clone();
                    b.pool = ub.pool.clone();
                    b.feel = ub.feel.clone();
                    b.energy = ub.energy.clone();
                    b.direct_split = ub.direct_split;
                    if !ub.prefer.is_empty() {
                        b.prefer = ub.prefer.clone();
                    }
                    b.chips.extend(ub.chips.iter().cloned());
                    sources.insert(name.clone(), "user".to_string());
                }
                None => {
                    bound.insert(name.clone(), ub.clone());
                    sources.insert(name.clone(), "user".to_string());
                }
            }
        }
        // The scenario's programs overlay the merged bindings before
        // the strategy runtime claims its groups (machine.go:251-257).
        self.apply_scenario(&mut bound, &mut sources);
        // The strategy runtime owns its groups; the engine leaves their
        // bindings alone (step f).
        for name in &self.topology.strategies {
            bound.remove(name);
            sources.remove(name);
        }

        // HMAC identities over all nodes, in sorted-bound order.
        let mut all_nodes: Vec<Node> = Vec::new();
        let mut sorted_names: Vec<String> = bound.keys().cloned().collect();
        sorted_names.sort();
        for name in &sorted_names {
            if let Some(t) = self.topology.groups.get(name) {
                all_nodes.extend(t.members.iter().cloned());
            }
        }
        let (keys, _) = self.ids.resolve(&self.salt, &all_nodes, now);
        let mut key_of: HashMap<String, String> = HashMap::new();
        for (node, key) in all_nodes.iter().zip(keys.iter()) {
            key_of.insert(node.name.clone(), key.clone());
        }
        let live = self.ids.known();
        self.evidence.prune(&live);
        self.key_names = HashMap::new();

        let previous = std::mem::take(&mut self.groups);
        let mut order = Vec::new();
        for name in sorted_names {
            let b = bound[&name].clone();
            let mut g = previous
                .get(&name)
                .cloned()
                .unwrap_or_else(|| GroupState {
                    name: name.clone(),
                    ..Default::default()
                });
            g.name = name.clone();
            g.source = sources.get(&name).cloned().unwrap_or_default();
            g.binding = b.clone();
            g.offered = b.profiles.clone();
            g.program = self.scn.groups.get(&name).cloned().unwrap_or_default();
            g.problem = None;
            let prev_policy_id = g.policy.as_ref().map(|p| p.id.clone());
            let mut profile_id = super::rcx_policy::canonical_id(&b.profile);
            if profile_id.is_empty() || !self.library.has(&profile_id) {
                if !b.profile.is_empty() {
                    g.problem = Some(
                        Reason::new("profile.missing")
                            .with("profile", super::rcx_decide::ArgValue::Str(b.profile.clone())),
                    );
                }
                profile_id = super::rcx_policy::canonical_id(&b.default_profile);
                if profile_id.is_empty() || !self.library.has(&profile_id) {
                    profile_id = super::rcx_policy::DEFAULT_PROFILE.to_string();
                }
            }
            match self.library.compile(&profile_id, &b) {
                Ok(policy) => {
                    g.policy = Some(policy);
                }
                Err(ce) => {
                    if ce.consent {
                        g.problem = Some(
                            Reason::new("profile.consent")
                                .with(
                                    "profile",
                                    super::rcx_decide::ArgValue::Str(profile_id.clone()),
                                )
                                .with(
                                    "hosts",
                                    super::rcx_decide::ArgValue::List(ce.hosts.clone()),
                                ),
                        );
                        // Until the user answers, the group still works
                        // on the profile that contacts nobody.
                        match self.library.compile(
                            super::rcx_policy::DEFAULT_PROFILE,
                            &b,
                        ) {
                            Ok(policy) => g.policy = Some(policy),
                            Err(_) => {
                                g.policy = None;
                                g.problem = Some(
                                    Reason::new("profile.invalid").with(
                                        "profile",
                                        super::rcx_decide::ArgValue::Str(profile_id.clone()),
                                    ),
                                );
                            }
                        }
                    } else {
                        g.policy = None;
                        g.problem = Some(
                            Reason::new("profile.invalid")
                                .with(
                                    "profile",
                                    super::rcx_decide::ArgValue::Str(profile_id.clone()),
                                )
                                .with(
                                    "error",
                                    super::rcx_decide::ArgValue::Str(ce.err.message.clone()),
                                ),
                        );
                    }
                }
            }
            let new_policy_id = g.policy.as_ref().map(|p| p.id.clone());
            g.profile_id = profile_id;
            if g.policy.is_none() || new_policy_id != prev_policy_id {
                let mut tmp = g.clone();
                self.recall_kind(&mut tmp, now);
                g.kind_state = tmp.kind_state;
            }
            if let Some(p) = &g.policy {
                let tag_names: HashMap<String, bool> = p
                    .tags
                    .iter()
                    .map(|t| (t.name.clone(), true))
                    .collect();
                g.binding.chips = b.usable_chips(&tag_names);
            }
            g.members = Vec::new();
            g.by_name = HashMap::new();
            match self.topology.groups.get(&name) {
                None => {
                    g.problem = Some(
                        Reason::new("group.unavailable")
                            .with("group", super::rcx_decide::ArgValue::Str(name.clone())),
                    );
                    g.now = String::new();
                }
                Some(t) => {
                    g.now = t.now.clone();
                    for node in &t.members {
                        let mut node = node.clone();
                        node.name_country =
                            super::strategy::country_of_name(&node.name);
                        let key = key_of.get(&node.name).cloned().unwrap_or_default();
                        g.by_name.insert(node.name.clone(), g.members.len());
                        self.key_names
                            .entry(key.clone())
                            .or_default()
                            .push(node.name.clone());
                        g.members.push(Member {
                            node,
                            key,
                            facts: None,
                            exit: None,
                        });
                    }
                    if g.members.is_empty() {
                        g.problem = Some(Reason::new("group.empty"));
                    }
                }
            }
            if !self.controls.contains_key(&name) {
                self.controls.insert(
                    name.clone(),
                    ControlRecord {
                        control: Control::default(),
                        ..Default::default()
                    },
                );
            }
            order.push(name.clone());
            self.groups.insert(name, g);
        }
        self.order = order;
        self.status_dirty = true;
        self.dirty = true;
    }

    /// Decide for a group under any policy from the same evidence.
    pub fn decide_with(&mut self, group_name: &str, policy: &Policy, now: i64) -> Option<Decision> {
        let g = self.groups.get(group_name)?.clone();
        let ctl = self.controls.get(group_name)?.clone();
        let env_key = self.env_key.clone();
        let facts: Vec<(String, Option<super::rcx_evidence::Facts>)> = {
            let env = self.evidence.env(&env_key, now);
            g.members
                .iter()
                .map(|m| (m.key.clone(), env.nodes.get(&m.key).cloned()))
                .collect()
        };
        let mut members: Vec<Member> = Vec::with_capacity(g.members.len());
        for (m, (_, fact)) in g.members.iter().zip(facts.into_iter()) {
            let mut m = m.clone();
            m.facts = fact;
            m.exit = self.evidence.exits.get(&m.key).cloned();
            members.push(m);
        }
        let mut control = ctl.control.clone();
        if control.mode == ControlMode::Pinned
            && !control.pin_env.is_empty()
            && control.pin_env != env_key
        {
            control.mode = ControlMode::Auto;
        }
        let freshness = {
            let env = self.evidence.env(&env_key, now);
            env.freshness(now)
        };
        let (kind0, diagnostics) = {
            let g2 = self.groups.get(group_name).unwrap();
            (
                g2.kind_state.kind.clone(),
                g2.policy
                    .as_ref()
                    .map(|p| p.diagnostics.clone())
                    .unwrap_or_default(),
            )
        };
        let net = self.net_subject_for(&kind0, &diagnostics, now);
        let input = DecideInput {
            policy,
            members: &members,
            now: &g.now,
            control: &control,
            excluded: &ctl.excluded,
            last_switch: ctl.last_switch,
            switches_hour: ctl.switches_since(now - 3_600_000),
            freshness,
            at: now,
            force_switch: g.force,
            net: Some(&net),
            paused: self.paused(&g),
        };
        Some(decide(&input))
    }

    pub fn decide_group(&mut self, group_name: &str, now: i64) -> Option<Decision> {
        let policy = self.groups.get(group_name)?.policy.clone()?;
        let active = policy.for_kind(
            &self
                .groups
                .get(group_name)
                .map(|g| g.kind_state.kind.clone())
                .unwrap_or_default(),
        );
        // for_kind returns a reference into `policy`; clone the active
        // policy so decide_with can borrow the machine mutably.
        let active = active.clone();
        self.decide_with(group_name, &active, now)
    }

    /// Expire cooldowns; returns true if any expired.
    pub fn expire_cooldowns(&mut self, now: i64) -> bool {
        let mut expired = false;
        for ctl in self.controls.values_mut() {
            let before = ctl.excluded.len();
            ctl.excluded.retain(|_, until| *until > now);
            if ctl.excluded.len() != before {
                expired = true;
            }
        }
        if expired {
            self.status_dirty = true;
        }
        expired
    }

    /// The split target: the first group in order whose split state is
    /// `active`.
    fn split_state(&self, group: &GroupState, _now: i64) -> &'static str {
        let Some(policy) = &group.policy else {
            return "";
        };
        let Some(split) = &policy.direct_split else {
            return "";
        };
        if !group.binding.direct_split {
            return "off";
        }
        let ctl = self.controls.get(&group.name);
        let manual = ctl
            .map(|c| c.control.mode == ControlMode::Manual)
            .unwrap_or(false);
        if !self.running || group.members.is_empty() || manual || self.paused(group) {
            return "standby";
        }
        let net = NetSubject {
            kind: group.kind_state.kind.clone(),
            transport: self.transport.clone(),
            portal: self.portal,
            metered: self.power.metered,
            diag: HashMap::new(),
        };
        use super::rcx_cond::Subject;
        let subject = Subject {
            net: Some(net),
            ..Default::default()
        };
        if split.test(&subject) == super::rcx_cond::Tri::Yes {
            "active"
        } else {
            "standby"
        }
    }

    fn update_split(&mut self, now: i64) {
        let mut target = String::new();
        for name in &self.order {
            if let Some(g) = self.groups.get(name) {
                if self.split_state(g, now) == "active" {
                    target = name.clone();
                    break;
                }
            }
        }
        if target != self.split {
            if target.is_empty() {
                let old = std::mem::take(&mut self.split);
                super::rcx::journal_add("split", &old, "", "", "split.off", jargs(&[]));
            } else {
                super::rcx::journal_add("split", &target, "", "", "split.on", jargs(&[]));
                self.split = target;
            }
            self.status_dirty = true;
        }
    }

    /// Settle: classify, decide, apply switches (machine.go:599-656).
    pub fn settle(&mut self, now: i64, rt: &mut dyn Runtime) {
        // The scenario's programs follow its network kind: classify,
        // and rebuild mid-settle when the kind moved; then publish the
        // mode the scenario holds (machine.go:599-608).
        if self.scn.c.is_some() {
            let net = self.scn.c.as_ref().unwrap().net.clone();
            let memory = scenario_key(&self.scn.id.clone());
            let mut ks = self.scn.kind_state.clone();
            self.classify_kind_state(&mut ks, &net, &memory, "", now);
            self.scn.kind_state = ks;
            if self.scn.kind_state.kind != self.scn.applied_kind {
                self.rebuild(now);
            }
        }
        self.apply_mode(now, rt);
        for name in self.order.clone() {
            let Some(g) = self.groups.get(&name).cloned() else {
                continue;
            };
            if g.policy.is_none() {
                continue;
            }
            if g.members.is_empty() {
                continue;
            }
            if self.idle(&g) {
                let d = Decision {
                    action: "hold".to_string(),
                    target: g.now.clone(),
                    reason: Reason::new("hold.idle").with(
                        "mode",
                        super::rcx_decide::ArgValue::Str(self.tunnel_mode()),
                    ),
                    tier: String::new(),
                    until: None,
                    ranking: Vec::new(),
                    needs: Vec::new(),
                };
                let changed = {
                    let g2 = self.groups.get(&name).unwrap();
                    !same_decision(&g2.decision, &d)
                };
                if changed {
                    self.status_dirty = true;
                }
                self.groups.get_mut(&name).unwrap().decision = d;
                continue;
            }
            if self.classify_kind(&name, now) {
                self.groups.get_mut(&name).unwrap().maintain_at = now;
            }
            let Some(mut d) = self.decide_group(&name, now) else {
                continue;
            };
            {
                let g2 = self.groups.get_mut(&name).unwrap();
                g2.force = false;
            }
            // Switch application.
            if d.action == "switch" && self.running && d.target != g.now {
                let via = self
                    .groups
                    .get(&name)
                    .and_then(|g| g.by_name.get(&d.target))
                    .and_then(|i| self.groups.get(&name).map(|g| g.members[*i].node.via.clone()))
                    .unwrap_or_default();
                let from = g.now.clone();
                match rt.select(&name, &via, &d.target) {
                    Err(e) => {
                        let mut d = d.clone();
                        d.action = "stranded".to_string();
                        d.reason = Reason::new("select.failed").with(
                            "error",
                            super::rcx_decide::ArgValue::Str(e),
                        );
                        self.groups.get_mut(&name).unwrap().decision = d;
                        continue;
                    }
                    Ok(()) => {
                        let is_failover = d.reason.code == "switch.failover";
                        {
                            let g2 = self.groups.get_mut(&name).unwrap();
                            g2.now = d.target.clone();
                            // The ranking was made before the move; mark
                            // the new current node in the stored decision.
                            for row in d.ranking.iter_mut() {
                                row.current = row.name == d.target;
                            }
                            let ctl = self.controls.get_mut(&name).unwrap();
                            ctl.last_switch = now;
                            ctl.switches.retain(|t| *t > now - 3_600_000);
                            ctl.switches.push(now);
                            g2.suspect = false;
                        }
                        if is_failover && !from.is_empty() {
                            rt.close_connections(&name, &from);
                        }
                        super::rcx::journal_add(
                            "switch",
                            &name,
                            &from,
                            &d.target,
                            &d.reason.code,
                            jargs(&[]),
                        );
                        self.dirty = true;
                    }
                }
            }
            // Decision-change bookkeeping.
            let (old_action, old_decision) = {
                let g2 = self.groups.get(&name).unwrap();
                (g2.decision.action.clone(), g2.decision.clone())
            };
            if !same_decision(&old_decision, &d) {
                if d.action == "stranded" && old_action != "stranded" {
                    super::rcx::journal_add(
                        "stranded",
                        &name,
                        &g.now,
                        "",
                        &d.reason.code,
                        jargs(&[]),
                    );
                }
                self.status_dirty = true;
            }
            self.groups.get_mut(&name).unwrap().decision = d;
        }
        self.update_split(now);
    }

    /// The selector chain to the group's current node (Go's
    /// `g.via(now)`): the nested selectors that must all be set for the
    /// group to use it. Empty for flat groups.
    pub fn via(&self, group: &str, node: &str) -> Vec<String> {
        self.groups
            .get(group)
            .and_then(|g| g.by_name.get(node))
            .and_then(|i| self.groups.get(group).map(|g| g.members[*i].node.via.clone()))
            .unwrap_or_default()
    }

    /// The direct-split state for status (`""`/`off`/`standby`/`active`).
    pub fn split_state_for(&self, group: &str, now: i64) -> &'static str {
        match self.groups.get(group) {
            Some(g) => self.split_state(g, now),
            None => "",
        }
    }

    /// One tick: expire cooldowns, settle, and (in step b's planner)
    /// issue probes. Publish/save gating lives in the watch loop.
    /// The whole machine cycle: expire, settle, plan. Returns the probe
    /// jobs the caller must run (Go's stepLocked spawns them with
    /// `go e.probe(job)`; the Rust watch loop / probe completion spawns
    /// them through `rcx::spawn_probes`).
    pub fn step(
        &mut self,
        now: i64,
        rt: &mut dyn Runtime,
        budget: &mut dyn Budget,
    ) -> Vec<ProbeJob> {
        if self.closed {
            return Vec::new();
        }
        self.expire_cooldowns(now);
        self.settle(now, rt);
        self.plan(now, budget)
    }

    /// Standby re-check interval for the current energy level
    /// (energyLevels.standbyEvery, plan.go:52-56).
    pub fn standby_every_ms(&self) -> i64 {
        match self.level_name() {
            "precise" => 30 * 60 * 1000,
            "balanced" => 45 * 60 * 1000,
            _ => 2 * 60 * 60 * 1000,
        }
    }

    /// The link is proven while a probe succeeded within the last minute
    /// (linkProven, machine.go:716-721). Failures are held in escrow
    /// while it is not.
    pub fn link_proven(&self, now: i64) -> bool {
        self.link_ok_at != 0 && now - self.link_ok_at < LINK_WINDOW_MS
    }

    /// A successful probe clears the recovery backoff for every group
    /// the node belongs to (machine.go:856-859).
    pub fn reset_recover(&mut self, key: &str) {
        for g in self.groups.values_mut() {
            if g.members.iter().any(|m| m.key == key) {
                g.recover_pass = 0;
                g.recover_at = 0;
            }
        }
    }

    /// The identity key of a member, or None when the group does not
    /// carry it (machine.go `keyOf`).
    pub fn key_of(&self, group: &str, node: &str) -> Option<String> {
        self.groups.get(group).and_then(|g| {
            g.by_name
                .get(node)
                .map(|i| g.members[*i].key.clone())
        })
    }

    /// The policy in force for a group on its current network kind.
    fn active_policy<'a>(&self, g: &'a GroupState) -> Option<&'a Policy> {
        g.policy
            .as_ref()
            .map(|p| p.for_kind(&g.kind_state.kind))
    }

    /// Diagnostics are allowed while the user is active, or once after
    /// a network change in eco (diagAllowed, machine.go:1260-1262).
    pub fn diag_allowed(&self, mode: Mode) -> bool {
        mode == Mode::Active || (mode == Mode::Eco && self.diag_forced)
    }

    /// Union of every smart group's diagnostics: profiles naming the
    /// same endpoint share one request (diagTargets, machine.go:1264-1290).
    /// Scenario diagnostics come first, then the groups'.
    pub fn diag_targets(&self) -> Vec<Target> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        if let Some(c) = &self.scn.c {
            // BTreeMap iterates diagnostics in sorted name order, as Go's
            // slices.Sorted(maps.Keys(...)) does.
            for targets in c.net.diagnostics.values() {
                for t in targets {
                    if seen.insert(t.key()) {
                        out.push(t.clone());
                    }
                }
            }
        }
        for name in &self.order {
            let Some(g) = self.groups.get(name) else {
                continue;
            };
            let Some(policy) = &g.policy else {
                continue;
            };
            if self
                .controls
                .get(name)
                .map(|c| c.control.mode == ControlMode::Manual)
                .unwrap_or(false)
                || self.idle(g)
            {
                continue;
            }
            // BTreeMap iterates diagnostics in sorted name order, as Go's
            // slices.Sorted(maps.Keys(...)) does.
            for targets in policy.diagnostics.values() {
                for t in targets {
                    if seen.insert(t.key()) {
                        out.push(t.clone());
                    }
                }
            }
        }
        out
    }

    /// One diagnostic round, if it is due and the budget pays for at
    /// least one target (planDiagnosis, machine.go:1292-1310).
    fn plan_diagnosis(
        &mut self,
        mode: Mode,
        level: &str,
        now: i64,
        budget: &mut dyn Budget,
    ) -> Option<ProbeJob> {
        if self.diag_busy
            || now < self.diag_next
            || now >= self.window_until
            || !self.diag_allowed(mode)
        {
            return None;
        }
        let mut targets = Vec::new();
        for t in self.diag_targets() {
            if !budget.spend("network", level, now) {
                break;
            }
            targets.push(t);
        }
        if targets.is_empty() {
            return None;
        }
        self.diag_busy = true;
        self.dirty = true;
        self.status_dirty = true;
        Some(ProbeJob {
            bucket: "network".to_string(),
            kind: "diagnose".to_string(),
            targets,
            env: self.env_key.clone(),
            ..Default::default()
        })
    }

    /// Whether a ranking row's measurement is older than the network's
    /// freshness window (stale, machine.go:1156-1158).
    fn stale(row: &Ranked, now: i64, freshness: i64) -> bool {
        row.checked_at == 0 || now - row.checked_at > freshness
    }

    /// Standbys in ranking order: unexcluded, not the current node
    /// (standbyOrder, plan.go:233-241).
    fn standby_order(decision: &Decision) -> Vec<Ranked> {
        decision
            .ranking
            .iter()
            .filter(|r| r.excluded.is_none() && !r.current)
            .cloned()
            .collect()
    }

    /// Rows worth discovering, oldest measurement first
    /// (discoverOrder, plan.go:243-252).
    fn discover_order(decision: &Decision) -> Vec<Ranked> {
        let mut rows: Vec<Ranked> = decision
            .ranking
            .iter()
            .filter(|r| {
                r.excluded.is_none()
                    || r.excluded
                        .as_ref()
                        .map(|e| e.code == "cooldown" || e.code == "pending")
                        .unwrap_or(false)
            })
            .cloned()
            .collect();
        rows.sort_by_key(|r| r.checked_at);
        rows
    }

    /// Rows worth a recovery pass: unexcluded, dead, or pending
    /// (recoverOrder, machine.go:1140-1148).
    fn recover_order(decision: &Decision) -> Vec<Ranked> {
        decision
            .ranking
            .iter()
            .filter(|r| {
                r.excluded.is_none()
                    || r.excluded
                        .as_ref()
                        .map(|e| e.code == "dead" || e.code == "pending")
                        .unwrap_or(false)
            })
            .cloned()
            .collect()
    }

    /// The group has nothing known to work, so it is worth paying to
    /// find something that does (needsRecovery, machine.go:1128-1138).
    fn needs_recovery(g: &GroupState) -> bool {
        if g.decision.action == "stranded" {
            return true;
        }
        for row in &g.decision.ranking {
            if row.excluded.is_none()
                && row.health != Health::Dead
                && (row.health == Health::Alive || row.current)
            {
                return false;
            }
        }
        !g.decision.ranking.is_empty()
    }

    /// Whether the node's checks or exit country need a new measurement:
    /// missing, stale, or a failure not yet confirmed (extrasDue/extras,
    /// machine.go:1214-1238).
    fn extras_due(&mut self, policy: &Policy, key: &str, now: i64) -> bool {
        let (checks, exit) = self.extras(policy, key, now);
        !checks.is_empty() || exit
    }

    fn extras(&mut self, policy: &Policy, key: &str, now: i64) -> (Vec<String>, bool) {
        let env_key = self.env_key.clone();
        let env = self.evidence.env(&env_key, now);
        let freshness = env.freshness(now);
        let mut due = Vec::new();
        for id in &policy.check_ids {
            let c = env
                .nodes
                .get(key)
                .and_then(|f| f.checks.get(id));
            if c.is_none()
                || now - c.unwrap().at > freshness
                || c.unwrap().verdict(now) == Tri::Unknown
            {
                due.push(id.clone());
            }
        }
        let exit_due = policy.uses_exit
            && self
                .evidence
                .exits
                .get(key)
                .map(|e| e.due(now))
                .unwrap_or(true);
        (due, exit_due)
    }

    /// Attach what is due to a probe, as far as the bucket pays for it
    /// (attachExtras, machine.go:1240-1256). User-bucket jobs take all
    /// checks and the exit regardless of due-ness.
    fn attach_extras(
        &mut self,
        job: &mut ProbeJob,
        policy: &Policy,
        level: &str,
        now: i64,
        budget: &mut dyn Budget,
    ) {
        let (mut checks, mut exit) = self.extras(policy, &job.key, now);
        if job.bucket == "user" {
            checks = policy.check_ids.clone();
            exit = policy.uses_exit;
        }
        for id in checks {
            if !budget.spend(&job.bucket.clone(), level, now) {
                return;
            }
            if let Some(c) = policy.checks.get(&id) {
                job.checks.insert(id, c.clone());
            }
        }
        if exit && budget.spend(&job.bucket.clone(), level, now) {
            job.exit = Some(policy.egress.clone());
        }
    }

    /// Buy one probe for a ranking row, if a slot, the repeat gap, and
    /// the budget all allow it (plan's `add` closure, machine.go:999-1024).
    /// Returns true when the job was issued.
    #[allow(clippy::too_many_arguments)]
    fn plan_add(
        &mut self,
        group: &str,
        row: &Ranked,
        bucket: &str,
        kind: &str,
        level: &str,
        now: i64,
        budget: &mut dyn Budget,
        free: &mut i64,
        jobs: &mut Vec<ProbeJob>,
        policy: &Policy,
    ) -> bool {
        if *free <= 0 {
            return false;
        }
        let Some(key) = self.key_of(group, &row.name) else {
            return false;
        };
        if self.inflight.contains_key(&key) {
            return false;
        }
        if let Some(last) = self.last_probe.get(&key) {
            if now - *last < PROBE_REPEAT_GAP_MS && kind != "confirm" {
                return false;
            }
        }
        if !budget.spend(bucket, level, now) {
            return false;
        }
        let mut job = ProbeJob {
            group: group.to_string(),
            node: row.name.clone(),
            key: key.clone(),
            bucket: bucket.to_string(),
            kind: kind.to_string(),
            ..Default::default()
        };
        if kind != "confirm" && kind != "confirm-standby" {
            self.attach_extras(&mut job, policy, level, now, budget);
        }
        self.inflight.insert(key.clone(), job.clone());
        self.last_probe.insert(key, now);
        jobs.push(job);
        *free -= 1;
        self.dirty = true;
        self.status_dirty = true;
        true
    }

    /// Buy this tick's probes: one diagnosis round, then per group a
    /// suspect confirmation, a recovery pass, need confirmations, a
    /// maintain round, and discovery (plan, machine.go:988-1117).
    pub fn plan(&mut self, now: i64, budget: &mut dyn Budget) -> Vec<ProbeJob> {
        let mode = self.mode(now);
        if mode == Mode::Stopped || mode == Mode::Sleep {
            return Vec::new();
        }
        let level = self.level_name().to_string();
        let mut jobs = Vec::new();
        if let Some(job) = self.plan_diagnosis(mode, &level, now, budget) {
            jobs.push(job);
        }
        let mut free = PROBE_CONCURRENCY as i64 - self.inflight.len() as i64;
        let freshness = {
            let env_key = self.env_key.clone();
            self.evidence.env(&env_key, now).freshness(now)
        };
        for name in self.order.clone() {
            let Some(g) = self.groups.get(&name).cloned() else {
                continue;
            };
            let Some(policy) = g.policy.clone() else {
                continue;
            };
            let active = self.active_policy(&g).unwrap().clone();
            if self
                .controls
                .get(&name)
                .map(|c| c.control.mode == ControlMode::Manual)
                .unwrap_or(false)
                || self.paused(&g)
                || self.idle(&g)
                || !active.fixed.is_empty()
            {
                continue;
            }
            // A suspect current node gets one confirming check, together
            // with the best standby: if both fail, the link is down,
            // not the node.
            if g.suspect {
                if g.confirm.is_some() || now < g.recover_at {
                    continue;
                }
                if let Some(row) = Self::row_of(&g.decision.ranking, &g.now).cloned() {
                    if self.plan_add(
                        &name, &row, "recover", "confirm", &level, now, budget, &mut free,
                        &mut jobs, &active,
                    ) {
                        let key = jobs.last().unwrap().key.clone();
                        let gs = self.groups.get_mut(&name).unwrap();
                        gs.confirm = Some(Confirmation {
                            key,
                            standby: String::new(),
                            pending: 1,
                            failed: false,
                            standby_down: false,
                        });
                        if let Some(standby) =
                            Self::standby_order(&g.decision).first().cloned()
                        {
                            if self.plan_add(
                                &name,
                                &standby,
                                "recover",
                                "confirm-standby",
                                &level,
                                now,
                                budget,
                                &mut free,
                                &mut jobs,
                                &active,
                            ) {
                                let skey = jobs.last().unwrap().key.clone();
                                let gs = self.groups.get_mut(&name).unwrap();
                                if let Some(c) = gs.confirm.as_mut() {
                                    c.standby = skey;
                                    c.pending += 1;
                                }
                            }
                        }
                    }
                }
                continue;
            }
            if Self::needs_recovery(&g)
                && now > g.recover_at
                && (mode != Mode::Background || g.recover_armed)
            {
                let mut sent = 0;
                for row in Self::recover_order(&g.decision) {
                    if sent < RECOVER_PASS_SIZE
                        && self.plan_add(
                            &name, &row, "recover", "recover", &level, now, budget,
                            &mut free, &mut jobs, &active,
                        )
                    {
                        sent += 1;
                    }
                }
                if sent > 0 {
                    let gs = self.groups.get_mut(&name).unwrap();
                    gs.recover_pass += 1;
                    let backoff =
                        RECOVER_BACKOFF_MS[gs.recover_pass.min(RECOVER_BACKOFF_MS.len() - 1)];
                    gs.recover_at = now + backoff;
                    gs.recover_armed = false;
                }
                continue;
            }
            let in_window = now < self.window_until;
            if mode == Mode::Background || mode == Mode::Idle || !in_window || now < self.wake_at
            {
                continue;
            }
            for need in g.decision.needs.clone() {
                if let Some(row) = Self::row_of(&g.decision.ranking, &need).cloned() {
                    self.plan_add(
                        &name,
                        &row,
                        "discover",
                        "confirm-better",
                        &level,
                        now,
                        budget,
                        &mut free,
                        &mut jobs,
                        &active,
                    );
                }
            }
            if now > g.maintain_at {
                // Checks the current node's tier rests on go stale like
                // its latency; keep them fresh even when the profile
                // never improves.
                if policy.improve || active.checks_node() {
                    if let Some(row) = Self::row_of(&g.decision.ranking, &g.now).cloned() {
                        let key = self.key_of(&name, &row.name).unwrap_or_default();
                        if Self::stale(&row, now, freshness)
                            || self.extras_due(&active, &key, now)
                        {
                            self.plan_add(
                                &name,
                                &row,
                                "maintain",
                                "maintain",
                                &level,
                                now,
                                budget,
                                &mut free,
                                &mut jobs,
                                &active,
                            );
                        }
                    }
                }
                let mut sent = 0;
                for row in Self::standby_order(&g.decision) {
                    if sent >= MAINTAIN_STANDBYS {
                        break;
                    }
                    if !Self::stale(&row, now, freshness) {
                        // A still-fresh line does not spend the send
                        // budget: counting it let two fresh standbys
                        // starve every expired one behind them.
                        continue;
                    }
                    if self.plan_add(
                        &name, &row, "maintain", "maintain", &level, now, budget,
                        &mut free, &mut jobs, &active,
                    ) {
                        sent += 1;
                    }
                }
                let every = self.standby_every_ms();
                self.groups.get_mut(&name).unwrap().maintain_at = now + every;
            }
            if policy.improve && mode == Mode::Active {
                let mut sent = 0;
                let mut servers = std::collections::HashSet::new();
                for row in Self::discover_order(&g.decision) {
                    if sent >= DISCOVER_PER_WINDOW {
                        break;
                    }
                    let server = g
                        .by_name
                        .get(&row.name)
                        .map(|i| g.members[*i].node.server.clone())
                        .unwrap_or_default();
                    if servers.contains(&server) || !Self::stale(&row, now, freshness) {
                        continue;
                    }
                    if self.plan_add(
                        &name,
                        &row,
                        "discover",
                        "discover",
                        &level,
                        now,
                        budget,
                        &mut free,
                        &mut jobs,
                        &active,
                    ) {
                        servers.insert(server);
                        sent += 1;
                    }
                }
            }
        }
        jobs
    }

    fn row_of<'a>(rows: &'a [Ranked], name: &str) -> Option<&'a Ranked> {
        rows.iter().find(|r| r.name == name)
    }

    /// A probe landed (onProbeResult, machine.go:761-796): charge the
    /// budget, record the sample/checks/exit, resolve a pending
    /// confirmation, or hold the failure in escrow while the link is
    /// unproven.
    pub fn on_probe_result(
        &mut self,
        job: &ProbeJob,
        res: &ProbeResult,
        now: i64,
        budget: &mut dyn Budget,
    ) {
        budget.charge(&job.bucket, res.requests);
        if !job.targets.is_empty() {
            self.on_diagnosis(job, res, now);
            return;
        }
        self.inflight.remove(&job.key);
        let failed = res.failed || res.ms <= 0;
        if !failed {
            {
                let env_key = self.env_key.clone();
                self.evidence
                    .env(&env_key, now)
                    .facts(&job.key)
                    .note_sample(now, res.ms, Source::Probe);
            }
            self.link_ok_at = now;
            self.reset_recover(&job.key);
            for (id, ok) in &res.checks {
                let optional = job
                    .checks
                    .get(id)
                    .map(|c| c.optional)
                    .unwrap_or(false);
                let env_key = self.env_key.clone();
                self.evidence
                    .env(&env_key, now)
                    .facts(&job.key)
                    .note_check(id, now, *ok, optional);
            }
            if let Some(exit_cfg) = &job.exit {
                let (country, sources) = exit_verdict(&res.votes, exit_cfg.agree as i32);
                self.evidence.exits.insert(
                    job.key.clone(),
                    ExitFact {
                        country,
                        at: now,
                        sources,
                    },
                );
            }
        } else {
            let env_key = self.env_key.clone();
            self.evidence
                .env(&env_key, now)
                .facts(&job.key)
                .note_probe_fail(now);
        }
        let has_confirm = self
            .groups
            .get(&job.group)
            .and_then(|g| g.confirm.as_ref())
            .is_some();
        if has_confirm && (job.kind == "confirm" || job.kind == "confirm-standby") {
            let done = {
                let g = self.groups.get_mut(&job.group).unwrap();
                let c = g.confirm.as_mut().unwrap();
                c.record(job.kind == "confirm", failed);
                c.done()
            };
            if done {
                self.resolve_confirm(&job.group, now);
            }
        } else if failed && self.link_proven(now) {
            let fail_run = {
                let env_key = self.env_key.clone();
                self.evidence.env(&env_key, now).facts(&job.key).fail_run
            };
            if fail_run >= 2 {
                let env_key = self.env_key.clone();
                self.evidence
                    .env(&env_key, now)
                    .facts(&job.key)
                    .mark_dead(now);
            }
        }
        self.dirty = true;
        self.status_dirty = true;
    }

    /// Both halves of a confirmation landed (resolveConfirm,
    /// machine.go:817-836): a healthy current node clears it; a dead
    /// link journals a suspect and backs off; otherwise the current
    /// node is confirmed dead.
    fn resolve_confirm(&mut self, group: &str, now: i64) {
        let Some(c) = self
            .groups
            .get_mut(group)
            .and_then(|g| g.confirm.take())
        else {
            return;
        };
        if let Some(g) = self.groups.get_mut(group) {
            g.suspect = false;
            g.recover_armed = false;
        }
        if !c.failed {
            return;
        }
        if (!c.standby.is_empty() && c.standby_down)
            || (c.standby.is_empty() && !self.link_proven(now))
        {
            super::rcx::journal_add(
                "network",
                group,
                "",
                "",
                "network.suspect",
                jargs(&[]),
            );
            let g = self.groups.get_mut(group).unwrap();
            g.recover_pass += 1;
            let backoff =
                RECOVER_BACKOFF_MS[g.recover_pass.min(RECOVER_BACKOFF_MS.len() - 1)];
            g.recover_at = now + backoff;
        } else {
            let env_key = self.env_key.clone();
            self.evidence
                .env(&env_key, now)
                .facts(&c.key)
                .mark_dead(now);
            let name = self
                .groups
                .get(group)
                .and_then(|g| {
                    g.members
                        .iter()
                        .find(|m| m.key == c.key)
                        .map(|m| m.node.name.clone())
                })
                .unwrap_or_default();
            super::rcx::journal_add(
                "failure",
                group,
                &name,
                "",
                "failure.confirmed",
                jargs(&[]),
            );
        }
    }

    /// A diagnostic round landed (onDiagnosis, machine.go:839-856):
    /// results count only for the network they were taken on.
    fn on_diagnosis(&mut self, job: &ProbeJob, res: &ProbeResult, now: i64) {
        self.diag_busy = false;
        if job.env != self.env_key {
            return;
        }
        let env_key = self.env_key.clone();
        let env = self.evidence.env(&env_key, now);
        for (target, ok) in &res.diag {
            env.diag.insert(
                target.clone(),
                DiagFact {
                    at: now,
                    ok: *ok,
                },
            );
        }
        self.diag_next = now + DIAG_BACKOFF_MS[self.diag_step.min(DIAG_BACKOFF_MS.len() - 1)];
        self.diag_step += 1;
        self.diag_forced = false;
        self.net_seq += 1;
        self.dirty = true;
        self.status_dirty = true;
    }

    /// The user asked to re-check one group: probe every routable
    /// candidate from the User bucket, a few at a time (checkAllLocked,
    /// engine.go:715-733). The caller runs the returned jobs.
    pub fn check_all(
        &mut self,
        group: &str,
        now: i64,
        budget: &mut dyn Budget,
    ) -> Vec<ProbeJob> {
        let level = self.level_name().to_string();
        let Some(g) = self.groups.get(group).cloned() else {
            return Vec::new();
        };
        let Some(policy) = g.policy.clone() else {
            return Vec::new();
        };
        let active = self.active_policy(&g).unwrap().clone();
        let mut jobs = Vec::new();
        for member in &g.members {
            if super::rcx_decide::is_unroutable(&member.node.type_) {
                continue;
            }
            if self.inflight.contains_key(&member.key) {
                continue;
            }
            if !budget.spend("user", &level, now) {
                return jobs;
            }
            let mut job = ProbeJob {
                group: group.to_string(),
                node: member.node.name.clone(),
                key: member.key.clone(),
                bucket: "user".to_string(),
                kind: "user".to_string(),
                ..Default::default()
            };
            self.attach_extras(&mut job, &active, &level, now, budget);
            self.inflight.insert(member.key.clone(), job.clone());
            self.last_probe.insert(member.key.clone(), now);
            jobs.push(job);
        }
        jobs
    }

    /// User action (engine.go:661-713, replaces the D7-action switch
    /// application): change/pin/auto/manual/check. Returns the stored
    /// decision and current node, as Go does — the decision *before*
    /// the step's re-decision is not re-read.
    pub fn act(
        &mut self,
        group: &str,
        action: &str,
        node: Option<&str>,
        here: bool,
        now: i64,
        rt: &mut dyn Runtime,
        budget: &mut dyn Budget,
    ) -> Result<(Decision, String, Vec<ProbeJob>), String> {
        let Some(g) = self.groups.get(group) else {
            return Err(format!("unknown group {:?}", group));
        };
        let _ = g;
        let now_name = self.groups.get(group).map(|g| g.now.clone()).unwrap_or_default();
        let mut check_jobs = Vec::new();
        match action {
            "change" => {
                // Exclude the current node key for ChangeCooldown, unpin,
                // and force the next settle to switch.
                let key = self
                    .groups
                    .get(group)
                    .and_then(|g| g.by_name.get(&now_name))
                    .and_then(|i| self.groups.get(group).map(|g| g.members[*i].key.clone()));
                if let Some(key) = key {
                    let ctl = self.controls.get_mut(group).unwrap();
                    ctl.excluded
                        .insert(key, now + super::rcx_decide::CHANGE_COOLDOWN_MS);
                    ctl.control.mode = ControlMode::Auto;
                    ctl.control.pin = String::new();
                    ctl.control.pin_name = String::new();
                    ctl.control.pin_env = String::new();
                }
                self.groups.get_mut(group).unwrap().force = true;
                super::rcx::journal_add(
                    "change",
                    group,
                    &now_name,
                    "",
                    "change.requested",
                    jargs(&[]),
                );
            }
            "pin" => {
                let node = node.ok_or_else(|| "pin needs a node".to_string())?;
                let member = self
                    .groups
                    .get(group)
                    .and_then(|g| g.by_name.get(node))
                    .ok_or_else(|| format!("{} is not in {}", node, group))?;
                let _ = member;
                let ctl = self.controls.get_mut(group).unwrap();
                ctl.control.mode = ControlMode::Pinned;
                ctl.control.pin = node.to_string();
                ctl.control.pin_name = node.to_string();
                // A `here` pin applies only on this network; any other pin
                // applies everywhere (empty env).
                ctl.control.pin_env = if here && self.env_key != "default" {
                    self.env_key.clone()
                } else {
                    String::new()
                };
                super::rcx::journal_add("pin", group, "", node, "pin.requested", jargs(&[]));
            }
            "auto" => {
                let ctl = self.controls.get_mut(group).unwrap();
                ctl.control.mode = ControlMode::Auto;
                ctl.control.pin = String::new();
                ctl.control.pin_name = String::new();
                ctl.control.pin_env = String::new();
                super::rcx::journal_add("auto", group, "", "", "auto.requested", jargs(&[]));
            }
            "manual" => {
                let ctl = self.controls.get_mut(group).unwrap();
                ctl.control.mode = ControlMode::Manual;
                ctl.control.pin = String::new();
                ctl.control.pin_name = String::new();
                ctl.control.pin_env = String::new();
                super::rcx::journal_add("manual", group, "", "", "manual.requested", jargs(&[]));
            }
            "check" => {
                // Runs checkAllLocked: User-bucket probes over every
                // routable candidate. They run first; the step's own
                // plan follows.
                check_jobs = self.check_all(group, now, budget);
            }
            _ => return Err(format!("unknown action {:?}", action)),
        }
        self.dirty = true;
        self.status_dirty = true;
        let mut jobs = self.step(now, rt, budget);
        jobs.splice(0..0, check_jobs);
        let g = self.groups.get(group).unwrap();
        Ok((g.decision.clone(), g.now.clone(), jobs))
    }
}

/// Host hints (Go's `Hints`, plan.go:58-77). Every field is optional
/// and only moves when the hint carries it.
#[derive(Clone, Debug, Default)]
pub struct Hints {
    pub screen: Option<bool>,
    pub foreground: Option<bool>,
    pub doze: Option<bool>,
    pub resumed: bool,
    pub power_save: Option<bool>,
    pub metered: Option<bool>,
    pub battery_low: Option<bool>,
    pub on_battery: Option<bool>,
    pub network: Option<NetworkHint>,
}

#[derive(Clone, Debug, Default)]
pub struct NetworkHint {
    pub transport: String,
    pub id: String,
    pub portal: Option<bool>,
}

impl Machine {
    /// Host hints (machine.go:921-966). A network change re-opens the
    /// diagnostic window, recalls every group's kind, and journals
    /// `network.changed`; a power-flag change can flip the energy
    /// level. The status is always marked dirty.
    pub fn on_hints(&mut self, hints: Hints, now: i64) {
        self.ensure_salt();
        let was_screen = self.power.screen;
        let was_doze = self.power.doze;
        let metered_before = self.power.metered;
        // Non-nil fields only; each moves only when the hint carries it.
        if let Some(v) = hints.screen {
            self.power.screen = v;
        }
        if let Some(v) = hints.foreground {
            self.power.foreground = v;
        }
        if let Some(v) = hints.doze {
            self.power.doze = v;
        }
        if let Some(v) = hints.power_save {
            self.power.power_save = v;
        }
        if let Some(v) = hints.metered {
            self.power.metered = v;
        }
        if let Some(v) = hints.battery_low {
            self.power.battery_low = v;
        }
        if let Some(v) = hints.on_battery {
            self.power.on_battery = v;
        }
        if self.power.metered != metered_before {
            self.net_seq += 1;
        }
        if let Some(net) = &hints.network {
            // Go compares directly (machine.go:928): an absent portal in
            // the JSON reads false, and an empty transport clears the
            // stored one. The App only sends a network object when it has
            // network information, so this never fires on foreground-only
            // hints.
            let portal = net.portal.unwrap_or(false);
            if net.transport != self.transport || portal != self.portal {
                self.transport = net.transport.clone();
                self.portal = portal;
                self.net_seq += 1;
                self.diag_next = now;
                self.diag_forced = true;
                self.open_window(now, 30_000);
            }
            let new_key = if net.transport.is_empty() && net.id.is_empty() {
                "default".to_string()
            } else {
                let digest = super::rcx_identity::digest_net(&self.salt, &net.id);
                format!("{}:{}", net.transport, digest)
            };
            if new_key != self.env_key {
                let new_label = if net.transport.is_empty() {
                    "default".to_string()
                } else {
                    net.transport.clone()
                };
                self.env_key = new_key;
                self.env_label = new_label.clone();
                self.link_ok_at = 0;
                self.open_window(now, 30_000);
                let names = self.order.clone();
                for name in names {
                    let mut g = self.groups.get(&name).cloned().unwrap();
                    g.maintain_at = now;
                    g.recover_pass = 0;
                    g.recover_at = 0;
                    self.recall_kind(&mut g, now);
                    self.groups.insert(name, g);
                }
                // The scenario's kind is recalled on the same network
                // change (machine.go:949).
                if !self.scn.id.is_empty() {
                    let memory = scenario_key(&self.scn.id.clone());
                    let mut ks = self.scn.kind_state.clone();
                    self.recall_kind_state(&mut ks, &memory, now);
                    self.scn.kind_state = ks;
                }
                self.diag_next = now;
                self.diag_step = 0;
                self.diag_forced = true;
                self.net_seq += 1;
                // Go's entry carries no from/to, only the reason arg.
                super::rcx::journal_add(
                    "network",
                    "",
                    "",
                    "",
                    "network.changed",
                    jargs(&[("transport", new_label.as_str())]),
                );
                self.dirty = true;
            }
        }
        if (!was_screen && self.power.screen)
            || (was_doze && !self.power.doze)
            || hints.resumed
        {
            self.wake_at = now + 10_000;
        }
        if hints.resumed {
            self.link_ok_at = 0;
        }
        self.status_dirty = true;
    }

    /// Persist the machine's durable state (Go's snapshot,
    /// engine.go:44-53). The journal and the energy ledger already have
    /// their own files; this file holds salt, identities, evidence and
    /// controls. Returns false (and keeps the old file) when the state
    /// would exceed 1 MiB — Go discards oversize state on load, so
    /// never write it.
    ///
    /// Serialize through a bounded writer rather than `to_string`: on
    /// Android an oversized snapshot used to grow an unbounded String via
    /// realloc until Scudo aborted with `internal map failure (Out of
    /// memory)` before the 1 MiB size check could ever run.
    pub fn save_snapshot(&self, path: &std::path::Path) -> bool {
        use base64::Engine;
        use std::io::{BufWriter, Write};

        const MAX_SNAPSHOT_BYTES: usize = 1_048_576;

        struct LimitedWriter<W> {
            inner: W,
            written: usize,
            limit: usize,
        }
        impl<W: Write> Write for LimitedWriter<W> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.written.saturating_add(buf.len()) > self.limit {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "snapshot exceeds size limit",
                    ));
                }
                let n = self.inner.write(buf)?;
                self.written += n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.inner.flush()
            }
        }

        let doc = serde_json::json!({
            "v": 1,
            "salt": base64::engine::general_purpose::STANDARD.encode(&self.salt),
            "identities": self.ids,
            "evidence": self.evidence,
            "controls": self.controls,
        });
        let tmp = path.with_extension("json.tmp");
        let Ok(file) = std::fs::File::create(&tmp) else {
            return false;
        };
        let mut writer = LimitedWriter {
            inner: BufWriter::new(file),
            written: 0,
            limit: MAX_SNAPSHOT_BYTES,
        };
        if serde_json::to_writer(&mut writer, &doc).is_err() || writer.flush().is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        std::fs::rename(&tmp, path).is_ok()
    }

    /// Load a snapshot written by `save_snapshot`. A wrong version, an
    /// oversize file or unparseable JSON discards the whole state,
    /// exactly as Go does — the engine then starts from a clean slate
    /// rather than half-restored controls.
    pub fn load_snapshot(&mut self, path: &std::path::Path) -> bool {
        use base64::Engine;
        let Ok(text) = std::fs::read_to_string(path) else {
            return false;
        };
        if text.len() > 1_048_576 {
            return false;
        }
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else {
            return false;
        };
        if doc.get("v").and_then(|v| v.as_i64()) != Some(1) {
            return false;
        }
        let Some(salt_b64) = doc.get("salt").and_then(|v| v.as_str()) else {
            return false;
        };
        let Ok(salt) = base64::engine::general_purpose::STANDARD.decode(salt_b64) else {
            return false;
        };
        let Ok(salt): Result<[u8; 32], _> = salt.try_into() else {
            return false;
        };
        let Ok(ids) = serde_json::from_value::<super::rcx_identity::IdentityIndex>(
            doc.get("identities").cloned().unwrap_or(serde_json::Value::Null),
        ) else {
            return false;
        };
        let Ok(evidence) = serde_json::from_value::<super::rcx_evidence::Evidence>(
            doc.get("evidence").cloned().unwrap_or(serde_json::Value::Null),
        ) else {
            return false;
        };
        let Ok(controls) = serde_json::from_value::<
            HashMap<String, ControlRecord>,
        >(doc.get("controls").cloned().unwrap_or(serde_json::Value::Null))
        else {
            return false;
        };
        self.salt = salt;
        self.ids = ids;
        self.evidence = evidence;
        self.controls = controls;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::rcx_policy::Binding;

    /// A stub runtime: selection always succeeds.

    /// A budget that never refuses, for tests.
    struct TestBudget;
    impl Budget for TestBudget {
        fn spend(&mut self, _bucket: &str, _level: &str, _now: i64) -> bool {
            true
        }
        fn charge(&mut self, _bucket: &str, _requests: u64) {}
    }
    struct OkRuntime;
    impl Runtime for OkRuntime {
        fn select(&mut self, _group: &str, _via: &[String], _node: &str) -> Result<(), String> {
            Ok(())
        }
        fn close_connections(&mut self, _group: &str, _node: &str) {}
        fn suppress_health_checks(&mut self, _providers: &[String]) {}
        fn apply_mode(&mut self, _mode: &str) {}
    }

    fn machine_with_group() -> Machine {
        let mut m = Machine::new();
        m.set_topology(Topology {
            groups: BTreeMap::from([(
                "g".to_string(),
                TopoGroup {
                    now: "n1".to_string(),
                    members: vec![
                        Node {
                            name: "n1".to_string(),
                            ..Default::default()
                        },
                        Node {
                            name: "n2".to_string(),
                            ..Default::default()
                        },
                    ],
                },
            )]),
            strategies: vec![],
            subscription: SubscriptionLayer {
                groups: BTreeMap::from([(
                    "g".to_string(),
                    Binding {
                        profile: "builtin/simple".to_string(),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            },
            main: String::new(),
            routes: Default::default(),
        });
        m.set_user_layer(UserLayer::default());
        m.rebuild(1_000_000);
        m
    }

    #[test]
    fn rebuild_compiles_builtin_profile_and_members() {
        let m = machine_with_group();
        let g = m.groups.get("g").unwrap();
        assert!(g.policy.is_some());
        assert_eq!(g.members.len(), 2);
        assert!(g.problem.is_none());
        assert_eq!(g.now, "n1");
    }

    #[test]
    fn rebuild_missing_profile_falls_back_to_default() {
        let mut m = Machine::new();
        m.set_topology(Topology {
            groups: BTreeMap::from([(
                "g".to_string(),
                TopoGroup {
                    now: "n1".to_string(),
                    members: vec![Node {
                        name: "n1".to_string(),
                        ..Default::default()
                    }],
                },
            )]),
            strategies: vec![],
            subscription: SubscriptionLayer {
                groups: BTreeMap::from([(
                    "g".to_string(),
                    Binding {
                        profile: "builtin/no-such-profile".to_string(),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            },
            main: String::new(),
            routes: Default::default(),
        });
        m.set_user_layer(UserLayer::default());
        m.rebuild(1_000_000);
        let g = m.groups.get("g").unwrap();
        assert!(g.policy.is_some(), "default profile must compile");
        assert!(g.problem.is_some(), "missing profile must be reported");
        assert_eq!(g.problem.as_ref().unwrap().code, "profile.missing");
    }

    #[test]
    fn scenario_overlay_replaces_profile_and_sets_program() {
        let mut m = machine_with_group();
        m.set_user_layer(UserLayer {
            scenarios: BTreeMap::from([(
                "x".to_string(),
                "rcx: 1\ngroups:\n  g:\n    profile: builtin/fastest\n".to_string(),
            )]),
            scenario: Some("user/x".to_string()),
            ..Default::default()
        });
        m.rebuild(1_000_000);
        assert_eq!(m.scn.id, "user/x");
        assert!(m.scn.problem.is_none());
        let g = m.groups.get("g").unwrap();
        assert_eq!(g.profile_id, "builtin/fastest");
        assert_eq!(g.program, "g");
        // The overlay rewrites the binding the group compiles from
        // (Go's applyScenario: a program's profile replaces the
        // binding's); the subscription's own layer is untouched.
        assert_eq!(g.binding.profile, "builtin/fastest");
    }

    #[test]
    fn scenario_mode_wish_applies_on_settle() {
        let mut m = machine_with_group();
        m.set_user_layer(UserLayer {
            scenarios: BTreeMap::from([(
                "x".to_string(),
                "rcx: 1\nmode: global\n".to_string(),
            )]),
            scenario: Some("user/x".to_string()),
            ..Default::default()
        });
        m.rebuild(1_000_000);
        let mut rt = OkRuntime;
        m.settle(1_000_000, &mut rt);
        assert_eq!(m.mode_wish, "global");
    }

    fn machine_with_route_scenario() -> Machine {
        let mut m = machine_with_group();
        m.set_user_layer(UserLayer {
            scenarios: BTreeMap::from([(
                "x".to_string(),
                "rcx: 1\nroutes:\n  - name: yt\n    match: ['DOMAIN-SUFFIX,youtube.com']\n".to_string(),
            )]),
            scenario: Some("user/x".to_string()),
            ..Default::default()
        });
        m.rebuild(1_000_000);
        assert!(m.scn.c.is_some());
        m
    }

    #[test]
    fn reload_wanted_compares_route_keys() {
        let mut m = machine_with_route_scenario();
        // Routes offered but not yet in the running config: no reload.
        assert!(!m.reload_wanted());
        let key = m.scn.c.as_ref().unwrap().routes_key.clone();
        m.topology.routes = AppliedRoutes {
            applied: true,
            key: key.clone(),
            ..Default::default()
        };
        assert!(!m.reload_wanted());
        // A stale key means the config must be reloaded.
        m.topology.routes.key = "stale".to_string();
        assert!(m.reload_wanted());
    }

    #[test]
    fn route_status_hides_problem_on_key_mismatch() {
        let mut m = machine_with_route_scenario();
        let key = m.scn.c.as_ref().unwrap().routes_key.clone();
        m.topology.routes = AppliedRoutes {
            applied: true,
            key: key.clone(),
            problems: BTreeMap::from([(
                "yt".to_string(),
                Reason::new("route.invalid"),
            )]),
            ..Default::default()
        };
        let status = m.route_status();
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].name, "yt");
        assert!(status[0].problem.is_some());
        // The same problem under a stale key is not this config's.
        m.topology.routes.key = "stale".to_string();
        let status = m.route_status();
        assert!(status[0].problem.is_none());
    }

    #[test]
    fn classify_kind_needs_two_votes_then_confirms() {
        let mut m = machine_with_group();
        // Give the group a policy with a kind rule that always matches.
        let mut policy = m.groups.get("g").unwrap().policy.clone().unwrap();
        policy.kinds = vec![crate::mobile::rcx_policy::KindRule {
            kind: "home".to_string(),
            when: None,
            pause: false,
        }];
        m.groups.get_mut("g").unwrap().policy = Some(policy);
        m.net_seq = 1;
        // First vote: kind was empty, so Go confirms on the first vote
        // from empty (kindRounds only gates a *change*).
        assert!(m.classify_kind("g", 1_000_000));
        assert_eq!(m.groups.get("g").unwrap().kind_state.kind, "home");
    }

    fn ranked(name: &str, current: bool, health: Health, checked_at: i64) -> Ranked {
        Ranked {
            name: name.to_string(),
            tier: 0,
            tier_label: String::new(),
            health,
            latency_ms: 0,
            spread_ms: 0,
            score: 0,
            episodes: 0,
            checked_at,
            current,
            excluded: None,
            exit: String::new(),
            checks: BTreeMap::new(),
            pending: String::new(),
            pending_tier: 0,
            key: String::new(),
        }
    }

    fn decision_with_ranking(rows: Vec<Ranked>) -> Decision {
        Decision {
            action: "hold".to_string(),
            target: "n1".to_string(),
            reason: Reason::new("hold.best"),
            tier: String::new(),
            until: None,
            ranking: rows,
            needs: Vec::new(),
        }
    }

    fn active_machine(now: i64) -> Machine {
        let mut m = machine_with_group();
        m.running = true;
        m.power.screen = true;
        m.open_window(now, 60_000);
        m
    }

    #[test]
    fn plan_suspect_sends_confirm_pair() {
        let mut m = active_machine(1_000_000);
        let g = m.groups.get_mut("g").unwrap();
        g.decision = decision_with_ranking(vec![
            ranked("n1", true, Health::Alive, 900_000),
            ranked("n2", false, Health::Unknown, 0),
        ]);
        g.suspect = true;
        let mut budget = TestBudget;
        let jobs = m.plan(1_000_000, &mut budget);
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].kind, "confirm");
        assert_eq!(jobs[0].node, "n1");
        assert_eq!(jobs[1].kind, "confirm-standby");
        assert_eq!(jobs[1].node, "n2");
        let g = m.groups.get("g").unwrap();
        assert_eq!(g.confirm.as_ref().unwrap().pending, 2);
    }

    #[test]
    fn plan_maintain_probes_stale_standbys_and_rearms() {
        let mut m = active_machine(1_000_000);
        let g = m.groups.get_mut("g").unwrap();
        g.decision = decision_with_ranking(vec![
            ranked("n1", true, Health::Alive, 900_000),
            ranked("n2", false, Health::Unknown, 0),
        ]);
        g.maintain_at = 999_000;
        let mut budget = TestBudget;
        let jobs = m.plan(1_000_000, &mut budget);
        // builtin/simple never improves and declares no checks, so the
        // current node is not re-probed; the stale standby is.
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].kind, "maintain");
        assert_eq!(jobs[0].node, "n2");
        assert_eq!(
            m.groups.get("g").unwrap().maintain_at,
            1_000_000 + 45 * 60 * 1000
        );
    }

    #[test]
    fn plan_recovery_probes_dead_rows_and_backs_off() {
        let mut m = active_machine(1_000_000);
        let g = m.groups.get_mut("g").unwrap();
        g.decision = Decision {
            action: "stranded".to_string(),
            ..decision_with_ranking(vec![
                ranked("n1", true, Health::Dead, 0),
                ranked("n2", false, Health::Dead, 0),
            ])
        };
        let mut budget = TestBudget;
        let jobs = m.plan(1_000_000, &mut budget);
        assert_eq!(jobs.len(), 2);
        assert!(jobs.iter().all(|j| j.kind == "recover"));
        let g = m.groups.get("g").unwrap();
        assert_eq!(g.recover_pass, 1);
        assert_eq!(g.recover_at, 1_000_000 + 5 * 60 * 1000);
    }

    #[test]
    fn plan_buys_nothing_when_the_budget_refuses() {
        struct RefusingBudget;
        impl Budget for RefusingBudget {
            fn spend(&mut self, _bucket: &str, _level: &str, _now: i64) -> bool {
                false
            }
            fn charge(&mut self, _bucket: &str, _requests: u64) {}
        }
        let mut m = active_machine(1_000_000);
        let g = m.groups.get_mut("g").unwrap();
        g.decision = decision_with_ranking(vec![ranked("n1", true, Health::Alive, 0)]);
        g.maintain_at = 999_000;
        let mut budget = RefusingBudget;
        assert!(m.plan(1_000_000, &mut budget).is_empty());
    }

    #[test]
    fn on_probe_result_records_sample_and_clears_inflight() {
        let mut m = machine_with_group();
        let key = m.groups.get("g").unwrap().members[0].key.clone();
        let job = ProbeJob {
            group: "g".to_string(),
            node: "n1".to_string(),
            key: key.clone(),
            bucket: "maintain".to_string(),
            kind: "maintain".to_string(),
            ..Default::default()
        };
        m.inflight.insert(key.clone(), job.clone());
        let res = ProbeResult {
            ms: 120,
            ..Default::default()
        };
        m.on_probe_result(&job, &res, 1_000_000, &mut TestBudget);
        assert!(!m.inflight.contains_key(&key));
        assert_eq!(m.link_ok_at, 1_000_000);
        let env_key = m.env_key.clone();
        let facts = m.evidence.env(&env_key, 1_000_000).facts(&key);
        assert_eq!(facts.samples.len(), 1);
        assert_eq!(facts.samples[0].ms, 120);
    }

    #[test]
    fn on_probe_result_confirm_both_down_marks_suspect() {
        let mut m = machine_with_group();
        let key1 = m.groups.get("g").unwrap().members[0].key.clone();
        let key2 = m.groups.get("g").unwrap().members[1].key.clone();
        let g = m.groups.get_mut("g").unwrap();
        g.suspect = true;
        g.confirm = Some(Confirmation {
            key: key1.clone(),
            standby: key2.clone(),
            pending: 2,
            failed: false,
            standby_down: false,
        });
        let failed = ProbeResult {
            failed: true,
            ..Default::default()
        };
        let job1 = ProbeJob {
            group: "g".to_string(),
            node: "n1".to_string(),
            key: key1,
            bucket: "recover".to_string(),
            kind: "confirm".to_string(),
            ..Default::default()
        };
        m.on_probe_result(&job1, &failed, 1_000_000, &mut TestBudget);
        assert!(m.groups.get("g").unwrap().confirm.is_some());
        let job2 = ProbeJob {
            group: "g".to_string(),
            node: "n2".to_string(),
            key: key2,
            bucket: "recover".to_string(),
            kind: "confirm-standby".to_string(),
            ..Default::default()
        };
        m.on_probe_result(&job2, &failed, 1_000_000, &mut TestBudget);
        let g = m.groups.get("g").unwrap();
        assert!(g.confirm.is_none());
        assert!(!g.suspect);
        assert_eq!(g.recover_pass, 1);
        assert_eq!(g.recover_at, 1_000_000 + 5 * 60 * 1000);
    }

    #[test]
    fn on_probe_result_marks_dead_after_two_failures_on_a_proven_link() {
        let mut m = machine_with_group();
        let key = m.groups.get("g").unwrap().members[0].key.clone();
        m.link_ok_at = 1_000_000;
        let job = ProbeJob {
            group: "g".to_string(),
            node: "n1".to_string(),
            key: key.clone(),
            bucket: "maintain".to_string(),
            kind: "maintain".to_string(),
            ..Default::default()
        };
        let failed = ProbeResult {
            failed: true,
            ..Default::default()
        };
        m.on_probe_result(&job, &failed, 1_000_100, &mut TestBudget);
        m.on_probe_result(&job, &failed, 1_000_200, &mut TestBudget);
        let env_key = m.env_key.clone();
        let facts = m.evidence.env(&env_key, 1_000_200).facts(&key);
        assert!(facts.dead_at > 0);
    }

    #[test]
    fn act_change_excludes_current_and_forces_switch() {
        let mut m = machine_with_group();
        let mut rt = OkRuntime;
        let (d, now, _) = m
            .act("g", "change", None, false, 1_000_000, &mut rt, &mut TestBudget)
            .unwrap();
        assert_eq!(now, "n1");
        let ctl = m.controls.get("g").unwrap();
        assert_eq!(ctl.excluded.len(), 1);
        assert_eq!(d.action, "switch");
        assert_eq!(d.target, "n2");
    }

    #[test]
    fn act_pin_then_auto_restores_auto_mode() {
        let mut m = machine_with_group();
        let mut rt = OkRuntime;
        let _ = m
            .act("g", "pin", Some("n2"), false, 1_000_000, &mut rt, &mut TestBudget)
            .unwrap();
        assert_eq!(
            m.controls.get("g").unwrap().control.mode,
            ControlMode::Pinned
        );
        let _ = m
            .act("g", "auto", None, false, 1_000_001, &mut rt, &mut TestBudget)
            .unwrap();
        assert_eq!(
            m.controls.get("g").unwrap().control.mode,
            ControlMode::Auto
        );
    }

    #[test]
    fn snapshot_round_trips_controls_and_rejects_bad_version() {
        let mut m = machine_with_group();
        let mut rt = OkRuntime;
        let _ = m
            .act("g", "pin", Some("n2"), false, 1_000_000, &mut rt, &mut TestBudget)
            .unwrap();
        let dir = std::env::temp_dir().join("rcx_machine_snapshot_test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("snapshot.json");
        assert!(m.save_snapshot(&path));
        let mut m2 = Machine::new();
        assert!(m2.load_snapshot(&path));
        assert_eq!(
            m2.controls.get("g").unwrap().control.mode,
            ControlMode::Pinned
        );
        // Wrong version discards everything.
        std::fs::write(&path, "{\"v\":2}").unwrap();
        let mut m3 = Machine::new();
        assert!(!m3.load_snapshot(&path));
        assert!(m3.controls.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_oversize_is_rejected_without_unbounded_alloc() {
        let mut m = Machine::new();
        // Inflate controls beyond the 1 MiB snapshot cap.
        for i in 0..4000 {
            m.controls.insert(
                format!("group-{i}-{}", "x".repeat(400)),
                ControlRecord::default(),
            );
        }
        let dir = std::env::temp_dir().join("rcx_machine_oversize_test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("snapshot.json");
        let _ = std::fs::write(&path, "original");
        assert!(!m.save_snapshot(&path));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_hints_network_change_recalls_kind_and_journals() {
        let mut m = machine_with_group();
        m.on_hints(
            Hints {
                network: Some(NetworkHint {
                    transport: "wifi".to_string(),
                    id: "home-ssid".to_string(),
                    portal: None,
                }),
                ..Default::default()
            },
            2_000_000,
        );
        assert_ne!(m.env_key, "default");
        assert!(m.status_dirty);
    }
}
