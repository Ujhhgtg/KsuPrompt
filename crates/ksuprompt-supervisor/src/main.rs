//! `ksupromptd`: KernelSU async authorization root supervisor daemon.

mod ipc;
mod policy;
mod settings;
mod store;

use anyhow::{Context, Result};
use ksu_uapi::{KSU_INVALID_APPID, is_ordinary_app_uid, packages_for_appid_from_list, uid_app_id};
use ksuprompt_ebpf::{EbpfObserver, SuEvent};
use ksuprompt_proto::{HostToSupervisor, PackageEntry, PromptStatusKind, SupervisorToHost};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::ipc::{HostConnection, spawn_ipc_server};
use crate::policy::{PolicyState, PolicyTracker};
use crate::settings::SettingsStore;
use crate::store::{IgnoreStore, PromptInstallIdentity};

const DEFAULT_DATA_DIR: &str = "/data/adb/ksuprompt";
const PROMPT_DEBOUNCE_SECS: u64 = 3;
const POLICY_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionKind {
    AllowOnly,
    AllowRestart,
    Ignore,
    Delete,
}

#[derive(Debug, Clone)]
struct PendingPrompt {
    prompt_id: u64,
    uid: u32,
    user_id: u32,
    user_name: Option<String>,
    primary_label: String,
    primary_package: String,
    packages: Vec<PackageEntry>,
    identity: PromptInstallIdentity,
    allow_only_token: String,
    allow_restart_token: String,
    ignore_token: String,
    delete_token: String,
}

#[derive(Debug)]
struct UidInfoReply {
    uid: u32,
    user_id: u32,
    user_name: Option<String>,
    primary_package: Option<String>,
    packages: Vec<PackageEntry>,
}

struct SyncQuerySlot {
    done: Mutex<Option<UidInfoReply>>,
    cvar: Condvar,
}

enum QueryKind {
    ObservePrompt,
    SyncVerify(Arc<SyncQuerySlot>),
}

#[derive(Debug, Deserialize)]
struct AuthorizeGrantOutput {
    granted: bool,
    restarted: bool,
    #[allow(dead_code)]
    key: String,
    restart_note: Option<String>,
}

struct SupervisorState {
    host: Option<Arc<HostConnection>>,
    system_context_ready: bool,
    prompts_by_id: HashMap<u64, PendingPrompt>,
    uid_to_prompt: HashMap<u32, u64>,
    token_to_action: HashMap<String, (u64, ActionKind)>,
    in_flight_observe_uids: HashSet<u32>,
    last_prompt_at: HashMap<u32, Instant>,
    pending_queries: HashMap<u64, QueryKind>,
    ignore_store: IgnoreStore,
    settings: SettingsStore,
}

struct Supervisor {
    authorize_bin: PathBuf,
    policy: PolicyTracker,
    next_prompt_id: AtomicU64,
    next_req_id: AtomicU64,
    state: Mutex<SupervisorState>,
}

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);
static OPEN_SETTINGS: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(sig: libc::c_int) {
    if sig == libc::SIGUSR1 {
        OPEN_SETTINGS.store(true, Ordering::Relaxed);
    } else {
        SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
    }
}

struct Config {
    data_dir: PathBuf,
    bpf_path: PathBuf,
    authorize_bin: PathBuf,
}

fn parse_args() -> Config {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("/data/adb/modules/ksuprompt/bin"));
    let mod_dir = exe_dir.parent().unwrap_or(&exe_dir).to_path_buf();

    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);
    let mut bpf_path = mod_dir.join("bpf/observe.bpf.o");
    let mut authorize_bin = exe_dir.join("ksuprompt-authorize");

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" if i + 1 < args.len() => {
                i += 1;
                data_dir = PathBuf::from(&args[i]);
            }
            "--bpf" if i + 1 < args.len() => {
                i += 1;
                bpf_path = PathBuf::from(&args[i]);
            }
            "--authorize" if i + 1 < args.len() => {
                i += 1;
                authorize_bin = PathBuf::from(&args[i]);
            }
            _ => {}
        }
        i += 1;
    }

    Config {
        data_dir,
        bpf_path,
        authorize_bin,
    }
}

fn init_logger() {
    struct SimpleStderrLogger;
    impl log::Log for SimpleStderrLogger {
        fn enabled(&self, meta: &log::Metadata) -> bool {
            meta.level() <= log::Level::Info
        }
        fn log(&self, record: &log::Record) {
            if self.enabled(record.metadata()) {
                eprintln!("[ksupromptd][{}] {}", record.level(), record.args());
            }
        }
        fn flush(&self) {}
    }
    static LOGGER: SimpleStderrLogger = SimpleStderrLogger;
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(log::LevelFilter::Info);
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        let fallback = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (idx, b) in buf.iter_mut().enumerate() {
            *b = ((fallback >> ((idx % 16) * 4)) as u8) ^ (idx as u8).wrapping_mul(37);
        }
    }
    let mut s = String::with_capacity(num_bytes * 2);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn write_runtime_token(data_dir: &Path) -> Result<String> {
    fs::create_dir_all(data_dir).with_context(|| format!("mkdir {}", data_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700));
    }
    let token = random_hex(32);
    let token_path = data_dir.join("runtime_token");
    let tmp = data_dir.join("runtime_token.tmp");
    fs::write(&tmp, format!("{token}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &token_path)?;
    Ok(token)
}

impl Supervisor {
    fn on_host_connected(self: &Arc<Self>, conn: Arc<HostConnection>, system_ready: bool) {
        let mut st = self.state.lock().unwrap();
        st.host = Some(conn.clone());
        st.system_context_ready = system_ready;
        if system_ready {
            self.republish_all_prompts_locked(&mut st, &conn);
        }
    }

    fn on_host_disconnected(self: &Arc<Self>) {
        let mut st = self.state.lock().unwrap();
        st.host = None;
        st.system_context_ready = false;
        st.in_flight_observe_uids.clear();
        // Wake any waiting sync verifiers so they don't hang.
        let pending = std::mem::take(&mut st.pending_queries);
        for (_, q) in pending {
            if let QueryKind::SyncVerify(slot) = q {
                *slot.done.lock().unwrap() = None;
                slot.cvar.notify_all();
            }
        }
    }

    fn on_host_message(self: &Arc<Self>, conn: Arc<HostConnection>, msg: HostToSupervisor) {
        match msg {
            HostToSupervisor::Hello { .. } => {}
            HostToSupervisor::SystemContextReady { ready } => {
                let mut st = self.state.lock().unwrap();
                st.system_context_ready = ready;
                if ready {
                    self.republish_all_prompts_locked(&mut st, &conn);
                }
            }
            HostToSupervisor::UidInfo {
                req_id,
                uid,
                user_id,
                user_name,
                primary_package,
                packages,
            } => {
                let reply = UidInfoReply {
                    uid,
                    user_id,
                    user_name,
                    primary_package,
                    packages,
                };
                let query = {
                    let mut st = self.state.lock().unwrap();
                    st.pending_queries.remove(&req_id)
                };
                match query {
                    Some(QueryKind::ObservePrompt) => {
                        self.handle_observe_uid_info(reply);
                    }
                    Some(QueryKind::SyncVerify(slot)) => {
                        *slot.done.lock().unwrap() = Some(reply);
                        slot.cvar.notify_all();
                    }
                    None => {}
                }
            }
            HostToSupervisor::SaveSettings { settings } => {
                let result = self.state.lock().unwrap().settings.save(settings);
                if let Err(err) = &result {
                    log::error!("Failed saving settings: {err:#}");
                }
                let _ = conn.send(&SupervisorToHost::SettingsSaved {
                    success: result.is_ok(),
                });
            }
            HostToSupervisor::ActionClicked { action_token } => {
                let sup = self.clone();
                let _ = std::thread::Builder::new()
                    .name("ksuprompt-act".into())
                    .spawn(move || sup.handle_action_token(&action_token, false));
            }
            HostToSupervisor::PromptDismissed { action_token } => {
                self.handle_action_token(&action_token, true);
            }
        }
    }

    fn on_policy_changed(self: &Arc<Self>, next: PolicyState) {
        let mut to_cancel: Vec<(u64, u32)> = Vec::new();
        let host = {
            let mut st = self.state.lock().unwrap();
            let granted_ids: Vec<u64> = st
                .prompts_by_id
                .values()
                .filter(|p| next.allows(p.uid))
                .map(|p| p.prompt_id)
                .collect();
            for pid in granted_ids {
                if let Some(removed) = remove_prompt_locked(&mut st, pid) {
                    to_cancel.push((removed.prompt_id, removed.user_id));
                }
            }
            st.host.clone()
        };

        if let Some(conn) = host {
            for (prompt_id, user_id) in to_cancel {
                log::info!("Canceling prompt #{prompt_id} after external KernelSU grant");
                let _ = conn.send(&SupervisorToHost::CancelPrompt { prompt_id, user_id });
            }
        }
    }

    fn show_settings(&self) {
        let st = self.state.lock().unwrap();
        if let Some(conn) = &st.host
            && st.system_context_ready
        {
            let msg = SupervisorToHost::ShowSettings {
                settings: st.settings.current(),
            };
            if let Err(err) = conn.send(&msg) {
                log::warn!("Failed opening settings: {err:#}");
            }
        } else {
            // The module action may run while system_server is still connecting.
            OPEN_SETTINGS.store(true, Ordering::Relaxed);
        }
    }

    fn on_su_event(&self, ev: SuEvent) {
        let uid = ev.uid;
        if !is_ordinary_app_uid(uid) {
            return;
        }
        if ev.kind == SuEvent::ROOT_TRANSITION {
            if !self.policy.should_notify_root(uid) {
                return;
            }
            let mut st = self.state.lock().unwrap();
            if st.system_context_ready
                && st.settings.should_toast(uid, ev.ktime_ns)
                && let Some(conn) = &st.host
            {
                let _ = conn.send(&SupervisorToHost::ShowRootToast { uid });
            }
            return;
        }
        if self.policy.is_uid_allowed(uid) {
            return;
        }

        let (conn, req_id) = {
            let mut st = self.state.lock().unwrap();
            if st.uid_to_prompt.contains_key(&uid) || st.in_flight_observe_uids.contains(&uid) {
                return;
            }
            if let Some(last) = st.last_prompt_at.get(&uid)
                && last.elapsed() < Duration::from_secs(PROMPT_DEBOUNCE_SECS)
            {
                return;
            }
            if !st.system_context_ready {
                log::info!(
                    "Observed su attempt uid={} pid={} comm={} (host not ready yet)",
                    uid,
                    ev.pid,
                    ev.comm_str()
                );
                return;
            }
            let Some(conn) = st.host.clone() else {
                return;
            };
            let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
            st.in_flight_observe_uids.insert(uid);
            st.pending_queries.insert(req_id, QueryKind::ObservePrompt);
            (conn, req_id)
        };

        log::info!(
            "Observed unauthorized su attempt: uid={} pid={} comm={} kind={}",
            uid,
            ev.pid,
            ev.comm_str(),
            ev.kind
        );
        if let Err(e) = conn.send(&SupervisorToHost::QueryUid { req_id, uid }) {
            log::warn!("QueryUid({uid}) send failed: {e:#}");
            let mut st = self.state.lock().unwrap();
            st.in_flight_observe_uids.remove(&uid);
            st.pending_queries.remove(&req_id);
        }
    }

    fn handle_observe_uid_info(&self, info: UidInfoReply) {
        let uid = info.uid;
        let user_id = info.user_id;

        if info.packages.is_empty() {
            let mut st = self.state.lock().unwrap();
            st.in_flight_observe_uids.remove(&uid);
            return;
        }

        // Cross-check UID against `/data/system/packages.list` as root-side sanity check.
        if !verify_uid_in_packages_list(uid, &info.packages) {
            log::warn!("UID {uid} failed /data/system/packages.list cross-check; skipping prompt");
            let mut st = self.state.lock().unwrap();
            st.in_flight_observe_uids.remove(&uid);
            return;
        }

        if self.policy.is_uid_allowed(uid) {
            let mut st = self.state.lock().unwrap();
            st.in_flight_observe_uids.remove(&uid);
            return;
        }

        let identity = PromptInstallIdentity::from_packages(uid, user_id, &info.packages);
        let ignore_key = identity.to_ignore_identity();
        let primary_package = info
            .primary_package
            .clone()
            .unwrap_or_else(|| info.packages[0].package_name.clone());
        let primary_label = primary_label_for_packages(&info.packages, &primary_package);
        let package_names: Vec<String> = info
            .packages
            .iter()
            .map(|p| p.package_name.clone())
            .collect();

        let maybe_post = {
            let mut st = self.state.lock().unwrap();
            st.in_flight_observe_uids.remove(&uid);

            if st.ignore_store.is_ignored(&ignore_key) {
                log::info!("UID {uid} ({primary_package}) is ignored; suppressing prompt");
                return;
            }
            if st.uid_to_prompt.contains_key(&uid) {
                return;
            }
            let Some(conn) = st.host.clone() else {
                return;
            };

            let prompt_id = self.next_prompt_id.fetch_add(1, Ordering::Relaxed);
            let allow_only_token = random_hex(16);
            let allow_restart_token = random_hex(16);
            let ignore_token = random_hex(16);
            let delete_token = random_hex(16);

            let prompt = PendingPrompt {
                prompt_id,
                uid,
                user_id,
                user_name: info.user_name.clone(),
                primary_label: primary_label.clone(),
                primary_package: primary_package.clone(),
                packages: info.packages,
                identity,
                allow_only_token: allow_only_token.clone(),
                allow_restart_token: allow_restart_token.clone(),
                ignore_token: ignore_token.clone(),
                delete_token: delete_token.clone(),
            };

            st.last_prompt_at.insert(uid, Instant::now());
            insert_prompt_locked(&mut st, prompt);

            Some((
                conn,
                SupervisorToHost::PostPrompt {
                    prefer_live: st.settings.current().prefer_live,
                    prompt_id,
                    uid,
                    user_id,
                    user_name: info.user_name,
                    primary_label,
                    primary_package,
                    package_names,
                    allow_only_action: allow_only_token,
                    allow_restart_action: allow_restart_token,
                    ignore_action: ignore_token,
                    delete_action: delete_token,
                },
            ))
        };

        if let Some((conn, msg)) = maybe_post
            && let Err(e) = conn.send(&msg)
        {
            log::warn!("PostPrompt failed for uid={uid}: {e:#}");
        }
    }

    fn handle_action_token(&self, token: &str, is_dismiss: bool) {
        let claimed = {
            let mut st = self.state.lock().unwrap();
            let Some(&(prompt_id, kind)) = st.token_to_action.get(token) else {
                return;
            };
            if is_dismiss && kind != ActionKind::Delete {
                return;
            }
            let prompt = remove_prompt_locked(&mut st, prompt_id);
            prompt.map(|p| (p, kind, st.host.clone()))
        };

        let Some((prompt, kind, host_opt)) = claimed else {
            return;
        };

        match kind {
            ActionKind::Delete => {
                log::info!(
                    "Prompt #{} dismissed for uid={} ({})",
                    prompt.prompt_id,
                    prompt.uid,
                    prompt.primary_package
                );
            }
            ActionKind::Ignore => {
                log::info!(
                    "Ignoring uid={} ({}) per user action",
                    prompt.uid,
                    prompt.primary_package
                );
                {
                    let mut st = self.state.lock().unwrap();
                    if let Err(e) = st.ignore_store.insert(prompt.identity.to_ignore_identity()) {
                        log::error!("Failed persisting ignore entry: {e:#}");
                    }
                }
                if let Some(conn) = host_opt {
                    let _ = conn.send(&SupervisorToHost::CancelPrompt {
                        prompt_id: prompt.prompt_id,
                        user_id: prompt.user_id,
                    });
                }
            }
            ActionKind::AllowOnly | ActionKind::AllowRestart => {
                let restart = kind == ActionKind::AllowRestart;
                self.execute_grant(prompt, restart, host_opt);
            }
        }
    }

    fn execute_grant(
        &self,
        prompt: PendingPrompt,
        restart: bool,
        host_opt: Option<Arc<HostConnection>>,
    ) {
        let display_name = prompt.primary_label.clone();
        let shared_pkg_count = prompt.packages.len();

        // 1. Re-verify KernelSU state: if already authorized externally, do not rewrite.
        if self.policy.is_uid_allowed(prompt.uid) {
            log::info!(
                "UID {} already authorized externally; canceling prompt",
                prompt.uid
            );
            if let Some(conn) = host_opt {
                let _ = conn.send(&SupervisorToHost::CancelPrompt {
                    prompt_id: prompt.prompt_id,
                    user_id: prompt.user_id,
                });
            }
            return;
        }

        // 2. Re-verify live installation identity via host before modifying KernelSU policy.
        let fresh_info = host_opt
            .as_ref()
            .and_then(|conn| self.sync_query_uid(conn, prompt.uid, Duration::from_secs(5)));

        let Some(fresh) = fresh_info else {
            log::warn!(
                "Cannot verify live package state for uid={}; aborting grant",
                prompt.uid
            );
            if let Some(conn) = host_opt {
                let _ = conn.send(&SupervisorToHost::UpdatePromptStatus {
                    prompt_id: prompt.prompt_id,
                    user_id: prompt.user_id,
                    display_name,
                    shared_pkg_count,
                    status: PromptStatusKind::VerifyTimeout,
                    auto_cancel_ms: 5000,
                });
            }
            return;
        };

        let fresh_id =
            PromptInstallIdentity::from_packages(fresh.uid, fresh.user_id, &fresh.packages);
        if fresh.packages.is_empty()
            || fresh_id != prompt.identity
            || !verify_uid_in_packages_list(prompt.uid, &fresh.packages)
        {
            log::warn!(
                "Installation identity changed for uid={} since prompt #{}; refusing stale action",
                prompt.uid,
                prompt.prompt_id
            );
            if let Some(conn) = host_opt {
                let _ = conn.send(&SupervisorToHost::UpdatePromptStatus {
                    prompt_id: prompt.prompt_id,
                    user_id: prompt.user_id,
                    display_name,
                    shared_pkg_count,
                    status: PromptStatusKind::IdentityChanged,
                    auto_cancel_ms: 5000,
                });
            }
            return;
        }

        // 3. Invoke `ksuprompt-authorize` to switch to Manager UID, write profile, readback, and optionally restart.
        let mut cmd = Command::new(&self.authorize_bin);
        cmd.args([
            "grant",
            "--uid",
            &prompt.uid.to_string(),
            "--key",
            &prompt.primary_package,
        ]);
        let mgr_appid = self.policy.manager_appid();
        if mgr_appid != KSU_INVALID_APPID {
            cmd.args(["--manager-uid", &mgr_appid.to_string()]);
        }
        if restart {
            cmd.arg("--restart");
            for pkg in &prompt.packages {
                cmd.args(["--package", &pkg.package_name]);
            }
            if let Some(comp) = prompt
                .packages
                .iter()
                .find(|p| p.package_name == prompt.primary_package)
                .and_then(|p| p.launch_component.as_deref())
                .or_else(|| {
                    prompt
                        .packages
                        .iter()
                        .find_map(|p| p.launch_component.as_deref())
                })
            {
                cmd.args(["--launch", comp]);
            }
        }

        let result = cmd.output();
        let _ = self.policy.refresh_snapshot();

        let Some(conn) = host_opt else {
            return;
        };

        match result {
            Ok(out) if out.status.success() => {
                let parsed: Option<AuthorizeGrantOutput> = serde_json::from_slice(&out.stdout).ok();
                match parsed {
                    Some(g) if g.granted => {
                        let (status, ttl) = if restart {
                            if g.restarted {
                                (PromptStatusKind::GrantedAndRestarted, 4000)
                            } else {
                                (
                                    PromptStatusKind::GrantedRestartFailed {
                                        reason: g
                                            .restart_note
                                            .unwrap_or_else(|| "no_launcher".into()),
                                    },
                                    6000,
                                )
                            }
                        } else {
                            (PromptStatusKind::Granted, 4000)
                        };
                        let _ = conn.send(&SupervisorToHost::UpdatePromptStatus {
                            prompt_id: prompt.prompt_id,
                            user_id: prompt.user_id,
                            display_name,
                            shared_pkg_count,
                            status,
                            auto_cancel_ms: ttl,
                        });
                    }
                    _ => {
                        log::error!(
                            "ksuprompt-authorize unexpected stdout for uid={}: {}",
                            prompt.uid,
                            String::from_utf8_lossy(&out.stdout)
                        );
                        let _ = conn.send(&SupervisorToHost::UpdatePromptStatus {
                            prompt_id: prompt.prompt_id,
                            user_id: prompt.user_id,
                            display_name,
                            shared_pkg_count,
                            status: PromptStatusKind::GrantReadbackFailed,
                            auto_cancel_ms: 6000,
                        });
                    }
                }
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                log::error!(
                    "ksuprompt-authorize failed for uid={}: {stderr}",
                    prompt.uid
                );
                let _ = conn.send(&SupervisorToHost::UpdatePromptStatus {
                    prompt_id: prompt.prompt_id,
                    user_id: prompt.user_id,
                    display_name,
                    shared_pkg_count,
                    status: PromptStatusKind::GrantWriteFailed,
                    auto_cancel_ms: 6000,
                });
            }
            Err(e) => {
                log::error!("failed spawning ksuprompt-authorize: {e}");
                let _ = conn.send(&SupervisorToHost::UpdatePromptStatus {
                    prompt_id: prompt.prompt_id,
                    user_id: prompt.user_id,
                    display_name,
                    shared_pkg_count,
                    status: PromptStatusKind::GrantSpawnFailed {
                        error: e.to_string(),
                    },
                    auto_cancel_ms: 6000,
                });
            }
        }
    }

    fn sync_query_uid(
        &self,
        conn: &Arc<HostConnection>,
        uid: u32,
        timeout: Duration,
    ) -> Option<UidInfoReply> {
        let slot = Arc::new(SyncQuerySlot {
            done: Mutex::new(None),
            cvar: Condvar::new(),
        });
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            st.pending_queries
                .insert(req_id, QueryKind::SyncVerify(slot.clone()));
        }
        if conn
            .send(&SupervisorToHost::QueryUid { req_id, uid })
            .is_err()
        {
            self.state.lock().unwrap().pending_queries.remove(&req_id);
            return None;
        }
        let guard = slot.done.lock().unwrap();
        let (mut guard, _) = slot
            .cvar
            .wait_timeout_while(guard, timeout, |v| v.is_none())
            .unwrap();
        self.state.lock().unwrap().pending_queries.remove(&req_id);
        guard.take()
    }

    /// Cancel stale notifications on a newly connected host and re-post active prompts
    /// with freshly rotated random action tokens.
    fn republish_all_prompts_locked(&self, st: &mut SupervisorState, conn: &Arc<HostConnection>) {
        let _ = conn.send(&SupervisorToHost::CancelAllPrompts);
        st.token_to_action.clear();

        let existing: Vec<PendingPrompt> = st.prompts_by_id.values().cloned().collect();
        for mut p in existing {
            if self.policy.is_uid_allowed(p.uid) {
                st.prompts_by_id.remove(&p.prompt_id);
                st.uid_to_prompt.remove(&p.uid);
                continue;
            }
            p.allow_only_token = random_hex(16);
            p.allow_restart_token = random_hex(16);
            p.ignore_token = random_hex(16);
            p.delete_token = random_hex(16);

            let package_names: Vec<String> = p
                .packages
                .iter()
                .map(|pkg| pkg.package_name.clone())
                .collect();
            let msg = SupervisorToHost::PostPrompt {
                prefer_live: st.settings.current().prefer_live,
                prompt_id: p.prompt_id,
                uid: p.uid,
                user_id: p.user_id,
                user_name: p.user_name.clone(),
                primary_label: p.primary_label.clone(),
                primary_package: p.primary_package.clone(),
                package_names,
                allow_only_action: p.allow_only_token.clone(),
                allow_restart_action: p.allow_restart_token.clone(),
                ignore_action: p.ignore_token.clone(),
                delete_action: p.delete_token.clone(),
            };
            insert_prompt_locked(st, p);
            let _ = conn.send(&msg);
        }
    }
}

fn insert_prompt_locked(st: &mut SupervisorState, p: PendingPrompt) {
    let pid = p.prompt_id;
    st.uid_to_prompt.insert(p.uid, pid);
    st.token_to_action
        .insert(p.allow_only_token.clone(), (pid, ActionKind::AllowOnly));
    st.token_to_action.insert(
        p.allow_restart_token.clone(),
        (pid, ActionKind::AllowRestart),
    );
    st.token_to_action
        .insert(p.ignore_token.clone(), (pid, ActionKind::Ignore));
    st.token_to_action
        .insert(p.delete_token.clone(), (pid, ActionKind::Delete));
    st.prompts_by_id.insert(pid, p);
}

fn remove_prompt_locked(st: &mut SupervisorState, prompt_id: u64) -> Option<PendingPrompt> {
    let p = st.prompts_by_id.remove(&prompt_id)?;
    if st.uid_to_prompt.get(&p.uid) == Some(&prompt_id) {
        st.uid_to_prompt.remove(&p.uid);
    }
    st.token_to_action.remove(&p.allow_only_token);
    st.token_to_action.remove(&p.allow_restart_token);
    st.token_to_action.remove(&p.ignore_token);
    st.token_to_action.remove(&p.delete_token);
    Some(p)
}

fn verify_uid_in_packages_list(uid: u32, pkgs: &[PackageEntry]) -> bool {
    let Ok(content) = fs::read_to_string("/data/system/packages.list") else {
        // Non-Android / test environment without packages.list
        return true;
    };
    let expected = packages_for_appid_from_list(&content, uid_app_id(uid));
    if expected.is_empty() {
        return false;
    }
    pkgs.iter()
        .any(|p| expected.iter().any(|e| e == &p.package_name))
}

fn primary_label_for_packages(pkgs: &[PackageEntry], primary_pkg: &str) -> String {
    pkgs.iter()
        .find(|p| p.package_name == primary_pkg)
        .or_else(|| pkgs.first())
        .map(|p| {
            if p.label.is_empty() {
                p.package_name.clone()
            } else {
                p.label.clone()
            }
        })
        .unwrap_or_else(|| primary_pkg.to_string())
}

fn main() {
    init_logger();
    if let Err(err) = run() {
        log::error!("fatal: {err:#}");
        std::process::exit(1);
    }
}

fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_signal as *const () as usize;
        // Omit SA_RESTART so poll() wakes up immediately on SIGTERM during soft reboot.
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// Exclusive process lockfile held for the entire daemon lifetime.
struct DaemonLock {
    _file: fs::File,
}

impl DaemonLock {
    fn acquire(path: &Path, max_wait: Duration) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("open lockfile {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }

        let deadline = Instant::now() + max_wait;
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                if Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                return Ok(None);
            }
            return Err(err).with_context(|| format!("flock {}", path.display()));
        }

        // Record our PID inside the locked file so emulated-soft-reboot.sh can signal us even without fuser.
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();
        Ok(Some(Self { _file: file }))
    }
}

fn run() -> Result<()> {
    let cfg = parse_args();
    install_signal_handlers();

    fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("mkdir {}", cfg.data_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&cfg.data_dir, fs::Permissions::from_mode(0o700));
    }

    let Some(_daemon_lock) = DaemonLock::acquire(
        &cfg.data_dir.join("supervisor.lock"),
        Duration::from_secs(3),
    )?
    else {
        log::info!("Another ksupromptd instance already holds supervisor.lock; exiting");
        return Ok(());
    };

    let token = write_runtime_token(&cfg.data_dir)?;
    let ignore_store = IgnoreStore::load(cfg.data_dir.join("ignored.json"))?;
    let policy = PolicyTracker::init();

    let supervisor = Arc::new(Supervisor {
        authorize_bin: cfg.authorize_bin,
        policy,
        next_prompt_id: AtomicU64::new(1),
        next_req_id: AtomicU64::new(1),
        state: Mutex::new(SupervisorState {
            host: None,
            system_context_ready: false,
            prompts_by_id: HashMap::new(),
            uid_to_prompt: HashMap::new(),
            token_to_action: HashMap::new(),
            in_flight_observe_uids: HashSet::new(),
            last_prompt_at: HashMap::new(),
            pending_queries: HashMap::new(),
            ignore_store,
            settings: SettingsStore::load(cfg.data_dir.join("settings.json")),
        }),
    });

    // 1. Watch KernelSU external UID policy changes.
    {
        let sup = supervisor.clone();
        supervisor.policy.spawn_watcher(move |next| {
            sup.on_policy_changed(next);
        });
    }

    // 2. Start abstract Unix socket IPC server for `ksuprompt-host`.
    {
        let sup_c = supervisor.clone();
        let sup_m = supervisor.clone();
        let sup_d = supervisor.clone();
        spawn_ipc_server(
            token,
            move |conn, ready| sup_c.on_host_connected(conn, ready),
            move |conn, msg| sup_m.on_host_message(conn, msg),
            move || sup_d.on_host_disconnected(),
        )?;
    }

    // 3. Load and attach eBPF kprobe observer (degraded mode if unavailable).
    let mut observer = match fs::read(&cfg.bpf_path) {
        Ok(bytes) => match EbpfObserver::load_from_bytes(&bytes) {
            Ok(obs) => {
                log::info!("eBPF observer loaded from {}", cfg.bpf_path.display());
                Some(obs)
            }
            Err(e) => {
                log::error!(
                    "eBPF observer failed to load (auto-discovery disabled, authorization still works): {e:#}"
                );
                None
            }
        },
        Err(e) => {
            log::error!(
                "eBPF object {} unreadable (auto-discovery disabled): {e}",
                cfg.bpf_path.display()
            );
            None
        }
    };

    log::info!("ksupromptd running (uid={})", unsafe { libc::getuid() });

    let mut last_policy_poll = Instant::now();
    let mut toast_requested = false;
    while !SHUTDOWN_FLAG.load(Ordering::Relaxed) {
        if OPEN_SETTINGS.swap(false, Ordering::Relaxed) {
            supervisor.show_settings();
        }
        if let Some(obs) = observer.as_mut() {
            let enabled = supervisor
                .state
                .lock()
                .unwrap()
                .settings
                .current()
                .root_toast;
            if enabled != toast_requested {
                toast_requested = enabled;
                if let Err(err) = obs.set_root_observation(enabled) {
                    log::warn!("Root Toast probes unavailable: {err:#}");
                }
            }
            match obs.poll_events(500, |ev| supervisor.on_su_event(ev)) {
                Ok(_) => {}
                Err(e) => {
                    log::warn!("eBPF ringbuf poll error: {e}");
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(500));
        }

        if last_policy_poll.elapsed() >= POLICY_POLL_INTERVAL {
            last_policy_poll = Instant::now();
            let policy = supervisor.policy.poll_pending(|| {
                let st = supervisor.state.lock().unwrap();
                st.uid_to_prompt.keys().copied().collect()
            });
            if let Some(next) = policy {
                supervisor.on_policy_changed(next);
            }
        }
    }

    log::info!("ksupromptd shutting down");
    if let Some(conn) = supervisor.state.lock().unwrap().host.clone() {
        let _ = conn.send(&SupervisorToHost::CancelAllPrompts);
        let _ = conn.send(&SupervisorToHost::Shutdown);
    }
    let _ = fs::remove_file(cfg.data_dir.join("runtime_token"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_lock_enforces_single_instance_and_releases_on_drop() {
        let dir = std::env::temp_dir().join(format!("ksuprompt_lock_test_{}", std::process::id()));
        let lock_path = dir.join("supervisor.lock");

        let lock1 = DaemonLock::acquire(&lock_path, Duration::from_millis(50))
            .unwrap()
            .expect("first acquire should succeed");
        let lock2 = DaemonLock::acquire(&lock_path, Duration::from_millis(50)).unwrap();
        assert!(
            lock2.is_none(),
            "second acquire must fail while lock1 is held"
        );

        drop(lock1);
        let lock3 = DaemonLock::acquire(&lock_path, Duration::from_millis(50)).unwrap();
        assert!(lock3.is_some(), "acquire after drop must succeed");

        drop(lock3);
        let _ = fs::remove_dir_all(&dir);
    }
}
