//! Use KernelSU policy events when available, otherwise recheck pending prompts by UID.

use anyhow::Result;
use ksu_uapi::{KSU_INVALID_APPID, KsuDriver, KsuUidPolicyEvent, UidPolicySnapshot, uid_app_id};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone)]
pub struct PolicyState {
    manager_appid: u32,
    allowed_uids: HashSet<u32>,
}

impl PolicyState {
    pub fn allows(&self, uid: u32) -> bool {
        uid_app_id(uid) == self.manager_appid || self.allowed_uids.contains(&uid)
    }

    fn for_pending(
        uids: Vec<u32>,
        manager_appid: u32,
        mut is_granted: impl FnMut(u32) -> Result<bool>,
    ) -> Self {
        // Keep a prompt on a failed query and retry that UID at the next poll.
        let allowed_uids = uids
            .into_iter()
            .filter(|&uid| matches!(is_granted(uid), Ok(true)))
            .collect();
        Self {
            manager_appid,
            allowed_uids,
        }
    }
}

impl From<UidPolicySnapshot> for PolicyState {
    fn from(snapshot: UidPolicySnapshot) -> Self {
        Self {
            manager_appid: snapshot.manager_appid,
            allowed_uids: snapshot
                .entries
                .into_iter()
                .filter(|entry| entry.allow_su != 0)
                .map(|entry| entry.uid)
                .collect(),
        }
    }
}

pub struct PolicyTracker {
    // Cache a full snapshot only while a working event stream keeps it current.
    snapshot: Arc<RwLock<Option<PolicyState>>>,
    driver: Option<Arc<KsuDriver>>,
}

impl PolicyTracker {
    pub fn init() -> Self {
        let driver = match KsuDriver::open() {
            Ok(driver) => Some(Arc::new(driver)),
            Err(e) => {
                log::error!("Failed to open KernelSU driver fd: {e:#}");
                None
            }
        };
        Self {
            snapshot: Arc::new(RwLock::new(None)),
            driver,
        }
    }

    pub fn refresh_snapshot(&self) -> Result<()> {
        let Some(driver) = &self.driver else {
            return Ok(());
        };
        if self.snapshot.read().unwrap().is_none() {
            return Ok(());
        }
        let next = driver.get_uid_policy_snapshot()?;
        if let Some(current) = self.snapshot.write().unwrap().as_mut() {
            *current = next.into();
        }
        Ok(())
    }

    pub fn manager_appid(&self) -> u32 {
        if let Some(snapshot) = self.snapshot.read().unwrap().as_ref()
            && snapshot.manager_appid != KSU_INVALID_APPID
        {
            return snapshot.manager_appid;
        }
        self.driver
            .as_ref()
            .and_then(|driver| driver.get_manager_appid().ok())
            .unwrap_or(KSU_INVALID_APPID)
    }

    pub fn is_uid_allowed(&self, uid: u32) -> bool {
        uid_app_id(uid) == self.manager_appid() || self.is_uid_granted(uid)
    }

    pub fn should_notify_root(&self, uid: u32) -> bool {
        uid_app_id(uid) != self.manager_appid() && self.is_uid_granted(uid)
    }

    fn is_uid_granted(&self, uid: u32) -> bool {
        if let Some(driver) = &self.driver
            && let Ok(granted) = driver.is_uid_granted_root(uid)
        {
            return granted;
        }
        self.snapshot
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|snapshot| snapshot.allowed_uids.contains(&uid))
    }

    /// Query only outstanding prompts. A partial result must never replace the full snapshot.
    pub fn poll_pending(&self, pending: impl FnOnce() -> Vec<u32>) -> Option<PolicyState> {
        let driver = self.driver.as_ref()?;
        if self.snapshot.read().unwrap().is_some() {
            return None;
        }
        let uids = pending();
        if uids.is_empty() {
            return None;
        }
        Some(PolicyState::for_pending(
            uids,
            self.manager_appid(),
            |uid| driver.is_uid_granted_root(uid),
        ))
    }

    pub fn spawn_watcher(&self, on_policy_changed: impl Fn(PolicyState) + Send + 'static) {
        let Some(driver) = self.driver.clone() else {
            return;
        };
        let (initial, mut events) = match open_policy_events(&driver) {
            Ok(pair) => pair,
            Err(e) => {
                log::info!("KernelSU policy events unavailable, polling pending UIDs: {e:#}");
                return;
            }
        };
        *self.snapshot.write().unwrap() = Some(initial);
        log::info!("Watching KernelSU UID policy events");
        let snapshot = self.snapshot.clone();
        let result = std::thread::Builder::new()
            .name("ksuprompt-policy".into())
            .spawn(move || {
                loop {
                    let next = match read_policy_update(&driver, &mut events) {
                        Ok(next) => next,
                        Err(e) => {
                            log::warn!(
                                "Policy event stream interrupted, polling pending UIDs: {e:#}"
                            );
                            *snapshot.write().unwrap() = None;
                            std::thread::sleep(std::time::Duration::from_secs(1));
                            let Ok((current, reopened)) = open_policy_events(&driver) else {
                                return;
                            };
                            events = reopened;
                            current
                        }
                    };
                    *snapshot.write().unwrap() = Some(next.clone());
                    on_policy_changed(next);
                }
            });
        if let Err(e) = result {
            log::warn!("Policy watcher failed to start, polling pending UIDs: {e}");
            *self.snapshot.write().unwrap() = None;
        }
    }
}

// Forks assign different meanings to the same UAPI version. Probe both operations.
fn open_policy_events(driver: &KsuDriver) -> Result<(PolicyState, File)> {
    let snapshot = driver.get_uid_policy_snapshot()?;
    let fd = driver.get_uid_policy_event_fd(snapshot.generation)?;
    Ok((snapshot.into(), File::from(fd)))
}

fn read_policy_update(driver: &KsuDriver, events: &mut File) -> Result<PolicyState> {
    let mut buf = [0u8; std::mem::size_of::<KsuUidPolicyEvent>()];
    events.read_exact(&mut buf)?;
    Ok(driver.get_uid_policy_snapshot()?.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksu_uapi::KsuUidPolicy;
    use std::os::fd::AsRawFd;

    #[test]
    fn pending_checks_match_snapshot_for_grants_and_manager_across_users() {
        let owner = 10123;
        let work = 1_010_123;
        let manager = 10456;
        let snapshot = PolicyState::from(UidPolicySnapshot {
            generation: 1,
            manager_appid: manager,
            default_umount_modules: false,
            entries: vec![
                KsuUidPolicy {
                    uid: owner,
                    ..Default::default()
                },
                KsuUidPolicy {
                    uid: work,
                    allow_su: 1,
                    ..Default::default()
                },
            ],
        });
        let pending = vec![owner, work, manager, 1_010_456];
        let polled = PolicyState::for_pending(pending.clone(), manager, |uid| Ok(uid == work));
        for uid in pending {
            assert_eq!(polled.allows(uid), snapshot.allows(uid));
        }
        assert!(!polled.allows(owner));
        assert!(polled.allows(work));
        assert!(polled.allows(1_010_456));
    }

    #[test]
    fn manager_never_gets_a_root_toast_even_with_an_explicit_grant() {
        let snapshot = PolicyState {
            manager_appid: 10037,
            allowed_uids: HashSet::from([10037, 1_010_037, 10362]),
        };
        let tracker = PolicyTracker {
            snapshot: Arc::new(RwLock::new(Some(snapshot))),
            driver: None,
        };
        for uid in [10037, 1_010_037] {
            assert!(tracker.is_uid_allowed(uid));
            assert!(!tracker.should_notify_root(uid));
        }
        assert!(tracker.should_notify_root(10362));
        assert!(!tracker.should_notify_root(1_010_362));
    }

    #[test]
    fn failed_query_keeps_only_the_unconfirmed_prompt_until_retry() {
        let first = PolicyState::for_pending(vec![10123, 10456], KSU_INVALID_APPID, |uid| {
            if uid == 10123 {
                anyhow::bail!("transient UID query error");
            }
            Ok(true)
        });
        assert!(!first.allows(10123));
        assert!(first.allows(10456));
        let retry = PolicyState::for_pending(vec![10123], KSU_INVALID_APPID, |_| Ok(true));
        assert!(retry.allows(10123));
    }

    #[test]
    fn unsupported_ioctls_enable_pending_checks_only() {
        // /dev/null returns ENOTTY for the optional KernelSU ioctls.
        let file = File::open("/dev/null").unwrap();
        let tracker = PolicyTracker {
            snapshot: Arc::new(RwLock::new(None)),
            driver: Some(Arc::new(KsuDriver::from_raw_dup(file.as_raw_fd()).unwrap())),
        };
        tracker.spawn_watcher(|_| panic!("unexpected event"));
        tracker.refresh_snapshot().unwrap();
        assert!(tracker.poll_pending(Vec::new).is_none());
        let partial = tracker.poll_pending(|| vec![10123]).unwrap();
        assert!(!partial.allows(10123));
        assert!(tracker.snapshot.read().unwrap().is_none());

        *tracker.snapshot.write().unwrap() = Some(PolicyState {
            manager_appid: 10456,
            allowed_uids: HashSet::new(),
        });
        assert!(
            tracker
                .poll_pending(|| panic!("event mode must skip polling"))
                .is_none()
        );
    }
}
