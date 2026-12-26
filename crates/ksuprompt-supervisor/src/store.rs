//! Installation identity modeling and persistent ignore store (`/data/adb/ksuprompt/ignored.json`).

use anyhow::{Context, Result};
use ksuprompt_proto::PackageEntry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Exact installation snapshot bound to an open notification prompt.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PackageInstallSnapshot {
    pub package_name: String,
    pub first_install_time: i64,
    pub version_code: i64,
    pub signing_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptInstallIdentity {
    pub uid: u32,
    pub user_id: u32,
    pub packages: Vec<PackageInstallSnapshot>,
}

/// Upgrade-preserving ignore key: keeps package set, `user_id`, `first_install_time`,
/// and `signing_digest`, while omitting `version_code` so ordinary in-place updates keep
/// the user's ignore choice, whereas uninstall + reinstall or UID reassignment gets a new key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IgnoredPackageKey {
    pub package_name: String,
    pub first_install_time: i64,
    pub signing_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IgnoreIdentity {
    pub uid: u32,
    pub user_id: u32,
    pub packages: Vec<IgnoredPackageKey>,
}

impl PromptInstallIdentity {
    pub fn from_packages(uid: u32, user_id: u32, pkgs: &[PackageEntry]) -> Self {
        let mut list: Vec<PackageInstallSnapshot> = pkgs
            .iter()
            .map(|p| PackageInstallSnapshot {
                package_name: p.package_name.clone(),
                first_install_time: p.first_install_time,
                version_code: p.version_code,
                signing_digest: p.signing_digest.clone(),
            })
            .collect();
        list.sort();
        Self {
            uid,
            user_id,
            packages: list,
        }
    }

    pub fn to_ignore_identity(&self) -> IgnoreIdentity {
        let mut list: Vec<IgnoredPackageKey> = self
            .packages
            .iter()
            .map(|p| IgnoredPackageKey {
                package_name: p.package_name.clone(),
                first_install_time: p.first_install_time,
                signing_digest: p.signing_digest.clone(),
            })
            .collect();
        list.sort();
        IgnoreIdentity {
            uid: self.uid,
            user_id: self.user_id,
            packages: list,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct IgnoreFile {
    version: u32,
    entries: BTreeSet<IgnoreIdentity>,
}

pub struct IgnoreStore {
    path: PathBuf,
    entries: BTreeSet<IgnoreIdentity>,
}

impl IgnoreStore {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Ok(Self {
                path,
                entries: BTreeSet::new(),
            });
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("read ignore store {}", path.display()))?;
        let parsed: IgnoreFile = serde_json::from_str(&raw).unwrap_or_default();
        Ok(Self {
            path,
            entries: parsed.entries,
        })
    }

    pub fn is_ignored(&self, id: &IgnoreIdentity) -> bool {
        self.entries.contains(id)
    }

    pub fn insert(&mut self, id: IgnoreIdentity) -> Result<()> {
        self.entries.insert(id);
        self.save()
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let file = IgnoreFile {
            version: 1,
            entries: self.entries.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file).context("serialize ignore store")?;
        fs::write(&tmp, &bytes).with_context(|| format!("write {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path)
            .with_context(|| format!("rename {} -> {}", tmp.display(), self.path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pkg(name: &str, install_time: i64, ver: i64, digest: &str) -> PackageEntry {
        PackageEntry {
            package_name: name.into(),
            label: name.into(),
            shared_user_id: None,
            shared_user_label: 0,
            first_install_time: install_time,
            version_code: ver,
            signing_digest: digest.into(),
            launch_component: None,
        }
    }

    #[test]
    fn ignore_preserves_in_place_upgrade_but_rejects_reinstall_or_uid_reuse() {
        let dir = std::env::temp_dir().join(format!("ksuprompt_store_test_{}", std::process::id()));
        let path = dir.join("ignored.json");
        let mut store = IgnoreStore::load(&path).unwrap();

        let v1 = PromptInstallIdentity::from_packages(
            10123,
            0,
            &[sample_pkg("com.example.foo", 1000, 1, "abc123")],
        );
        store.insert(v1.to_ignore_identity()).unwrap();

        // Reload from disk and test in-place upgrade (version_code 1 -> 2, same install_time & sig)
        let reloaded = IgnoreStore::load(&path).unwrap();
        let v2 = PromptInstallIdentity::from_packages(
            10123,
            0,
            &[sample_pkg("com.example.foo", 1000, 2, "abc123")],
        );
        assert!(reloaded.is_ignored(&v2.to_ignore_identity()));
        assert_ne!(v1, v2); // exact prompt identity detects version change

        // Reinstall changes first_install_time -> NOT ignored
        let reinstalled = PromptInstallIdentity::from_packages(
            10123,
            0,
            &[sample_pkg("com.example.foo", 2000, 2, "abc123")],
        );
        assert!(!reloaded.is_ignored(&reinstalled.to_ignore_identity()));

        // UID reassigned to a different package -> NOT ignored
        let reused = PromptInstallIdentity::from_packages(
            10123,
            0,
            &[sample_pkg("com.other.bar", 1000, 1, "def456")],
        );
        assert!(!reloaded.is_ignored(&reused.to_ignore_identity()));

        let _ = fs::remove_dir_all(&dir);
    }
}
