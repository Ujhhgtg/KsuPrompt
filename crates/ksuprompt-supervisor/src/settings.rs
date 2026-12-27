use anyhow::Result;
use ksuprompt_proto::Settings;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

const TOAST_WINDOW_NS: u64 = 3_000_000_000;

pub struct SettingsStore {
    path: PathBuf,
    current: Settings,
    last_toast_ns: HashMap<u32, u64>,
}

impl SettingsStore {
    pub fn load(path: PathBuf) -> Self {
        let current = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|err| {
                log::warn!("Invalid settings, using defaults: {err}");
                Settings::default()
            }),
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    log::warn!("Cannot read settings: {err}");
                }
                Settings::default()
            }
        };
        Self {
            path,
            current,
            last_toast_ns: HashMap::new(),
        }
    }

    pub fn current(&self) -> Settings {
        self.current
    }

    pub fn save(&mut self, next: Settings) -> Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(&next)?)?;
        fs::rename(tmp, &self.path)?;
        if self.current.dedup_toast != next.dedup_toast || !next.root_toast {
            self.last_toast_ns.clear();
        }
        self.current = next;
        Ok(())
    }

    pub fn should_toast(&mut self, uid: u32, now_ns: u64) -> bool {
        if !self.current.root_toast || !self.current.dedup_toast {
            return self.current.root_toast;
        }
        if let Some(last) = self.last_toast_ns.get(&uid)
            && now_ns.saturating_sub(*last) < TOAST_WINDOW_NS
        {
            return false;
        }
        self.last_toast_ns.insert(uid, now_ns);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_survive_reload_and_dedup_by_full_uid() {
        let path =
            std::env::temp_dir().join(format!("ksuprompt-settings-{}.json", std::process::id()));
        let mut store = SettingsStore::load(path.clone());
        assert_eq!(store.current(), Settings::default());
        assert!(!store.should_toast(10123, 0));
        assert!(!store.should_toast(10123, 1));
        let mut next = Settings {
            prefer_live: false,
            root_toast: true,
            dedup_toast: true,
        };
        store.save(next).unwrap();
        let mut store = SettingsStore::load(path.clone());
        assert_eq!(store.current(), next);
        assert!(store.should_toast(10123, 0));
        assert!(!store.should_toast(10123, TOAST_WINDOW_NS - 1));
        assert!(store.should_toast(1_010_123, TOAST_WINDOW_NS - 1));
        assert!(store.should_toast(10123, TOAST_WINDOW_NS));
        next.root_toast = false;
        store.save(next).unwrap();
        assert!(!store.should_toast(10124, TOAST_WINDOW_NS));
        fs::remove_file(path).unwrap();
    }
}
