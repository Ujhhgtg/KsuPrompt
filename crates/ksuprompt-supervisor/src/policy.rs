//! KernelSU authoritative UID policy cache backed by `GET_UID_POLICY_SNAPSHOT` and
//! `GET_UID_POLICY_EVENT_FD`.

use anyhow::Result;
use ksu_uapi::{KSU_INVALID_APPID, KsuDriver, KsuUidPolicyEvent, uid_app_id};
use std::collections::HashSet;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::sync::{Arc, RwLock};

#[derive(Debug, Default, Clone)]
pub struct PolicyState {
    pub generation: u64,
    pub manager_appid: u32,
    pub allowed_uids: HashSet<u32>,
}

pub struct PolicyTracker {
    state: Arc<RwLock<PolicyState>>,
    driver: Option<Arc<KsuDriver>>,
}

impl PolicyTracker {
    pub fn init() -> Self {
        let state = Arc::new(RwLock::new(PolicyState {
            generation: 0,
            manager_appid: KSU_INVALID_APPID,
            allowed_uids: HashSet::new(),
        }));
        match KsuDriver::open() {
            Ok(drv) => {
                let drv = Arc::new(drv);
                let tracker = Self {
                    state,
                    driver: Some(drv),
                };
                if let Err(e) = tracker.refresh_snapshot() {
                    log::warn!("Initial UID policy snapshot failed: {e:#}");
                }
                tracker
            }
            Err(e) => {
                log::error!("Failed to open KernelSU driver fd: {e:#}");
                Self {
                    state,
                    driver: None,
                }
            }
        }
    }

    pub fn refresh_snapshot(&self) -> Result<PolicyState> {
        let Some(drv) = &self.driver else {
            anyhow::bail!("KernelSU driver unavailable");
        };
        let snap = drv.get_uid_policy_snapshot()?;
        let allowed_uids: HashSet<u32> = snap
            .entries
            .iter()
            .filter(|e| e.allow_su != 0)
            .map(|e| e.uid)
            .collect();
        let new_state = PolicyState {
            generation: snap.generation,
            manager_appid: snap.manager_appid,
            allowed_uids,
        };
        *self.state.write().unwrap() = new_state.clone();
        Ok(new_state)
    }

    pub fn manager_appid(&self) -> u32 {
        let cached = self.state.read().unwrap().manager_appid;
        if cached != KSU_INVALID_APPID {
            return cached;
        }
        if let Some(drv) = &self.driver
            && let Ok(appid) = drv.get_manager_appid() {
                return appid;
            }
        KSU_INVALID_APPID
    }

    pub fn is_manager_uid(&self, uid: u32) -> bool {
        let mgr = self.manager_appid();
        mgr != KSU_INVALID_APPID && uid_app_id(uid) == mgr
    }

    /// Authoritative check: checks live KernelSU ioctl when available, falling back to snapshot.
    pub fn is_uid_allowed(&self, uid: u32) -> bool {
        if self.is_manager_uid(uid) {
            return true;
        }
        if let Some(drv) = &self.driver
            && let Ok(granted) = drv.is_uid_granted_root(uid) {
                return granted;
            }
        self.state.read().unwrap().allowed_uids.contains(&uid)
    }

    /// Spawn a background watcher on `GET_UID_POLICY_EVENT_FD` that invokes `on_policy_changed`
    /// whenever KernelSU's allowlist or manager appid changes externally.
    pub fn spawn_watcher<F>(&self, on_policy_changed: F)
    where
        F: Fn(PolicyState) + Send + 'static,
    {
        let Some(drv) = self.driver.clone() else {
            return;
        };
        let state = self.state.clone();
        let _ = std::thread::Builder::new()
            .name("ksuprompt-policy".into())
            .spawn(move || {
                let mut generation = state.read().unwrap().generation;
                loop {
                    let event_fd: OwnedFd = match drv.get_uid_policy_event_fd(generation) {
                        Ok(fd) => fd,
                        Err(e) => {
                            log::warn!("GET_UID_POLICY_EVENT_FD unavailable: {e:#}");
                            return;
                        }
                    };
                    let mut file = std::fs::File::from(event_fd);
                    let mut buf = [0u8; std::mem::size_of::<KsuUidPolicyEvent>()];
                    loop {
                        match file.read_exact(&mut buf) {
                            Ok(()) => {
                                // Event read advances the kernel cursor; now fetch fresh snapshot.
                                match drv.get_uid_policy_snapshot() {
                                    Ok(snap) => {
                                        generation = snap.generation;
                                        let allowed_uids: HashSet<u32> = snap
                                            .entries
                                            .iter()
                                            .filter(|e| e.allow_su != 0)
                                            .map(|e| e.uid)
                                            .collect();
                                        let next = PolicyState {
                                            generation: snap.generation,
                                            manager_appid: snap.manager_appid,
                                            allowed_uids,
                                        };
                                        *state.write().unwrap() = next.clone();
                                        on_policy_changed(next);
                                    }
                                    Err(e) => {
                                        log::warn!("refresh snapshot after policy event failed: {e:#}");
                                    }
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                log::warn!("policy event fd read ended: {e}; reopening");
                                break;
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            });
    }
}
