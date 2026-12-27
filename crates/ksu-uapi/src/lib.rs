//! KernelSU v3.3.2 (commit fdd2012b) UAPI definitions, driver fd helpers,
//! default root profile construction, and `pick_primary` shared-UID key selection.

use anyhow::{Context, Result, bail};
use std::ffi::CStr;
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub const KSU_INSTALL_MAGIC1: u32 = 0xDEAD_BEEF;
pub const KSU_INSTALL_MAGIC2: u32 = 0xCAFE_BABE;

pub const KSU_APP_PROFILE_VER: u32 = 4;
pub const KSU_MAX_PACKAGE_NAME: usize = 256;
pub const KSU_MAX_GROUPS: usize = 32;
pub const KSU_SELINUX_DOMAIN: usize = 64;
pub const KSU_DEFAULT_SELINUX_DOMAIN: &str = "u:r:ksu:s0";

pub const FLAG_KSU_NO_NEW_PRIVS: u64 = 1u64 << 0;

pub const KSU_NS_INHERITED: i32 = 0;
pub const KSU_NS_GLOBAL: i32 = 1;
pub const KSU_NS_INDIVIDUAL: i32 = 2;

pub const PER_USER_RANGE: u32 = 100_000;
pub const FIRST_APPLICATION_UID: u32 = 10_000;
pub const LAST_APPLICATION_UID: u32 = 19_999;
pub const KSU_INVALID_APPID: u32 = u32::MAX;

pub const KSU_GET_INFO_FLAG_LKM: u32 = 1 << 0;
pub const KSU_GET_INFO_FLAG_MANAGER: u32 = 1 << 1;
pub const KSU_GET_INFO_FLAG_LATE_LOAD: u32 = 1 << 2;
pub const KSU_GET_INFO_FLAG_PR_BUILD: u32 = 1 << 3;
pub const KSU_GET_INFO_FLAG_BUNDLED: u32 = 1 << 4;
pub const KSU_GET_INFO_FLAG_PREINIT: u32 = 1 << 5;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)
}

pub const KSU_IOCTL_GET_INFO: u32 = ioc(IOC_READ, b'K', 2, size_of::<KsuGetInfoCmd>());
pub const KSU_IOCTL_GET_INFO_LEGACY: u32 = ioc(IOC_READ, b'K', 2, 0);
pub const KSU_IOCTL_UID_GRANTED_ROOT: u32 = ioc(IOC_READ | IOC_WRITE, b'K', 8, 0);
pub const KSU_IOCTL_UID_SHOULD_UMOUNT: u32 = ioc(IOC_READ | IOC_WRITE, b'K', 9, 0);
pub const KSU_IOCTL_GET_MANAGER_APPID: u32 = ioc(IOC_READ, b'K', 10, 0);
pub const KSU_IOCTL_GET_APP_PROFILE: u32 = ioc(IOC_READ | IOC_WRITE, b'K', 11, 0);
pub const KSU_IOCTL_SET_APP_PROFILE: u32 = ioc(IOC_WRITE, b'K', 12, 0);
pub const KSU_IOCTL_GET_UID_POLICY_SNAPSHOT: u32 = ioc(
    IOC_READ | IOC_WRITE,
    b'K',
    24,
    size_of::<KsuGetUidPolicySnapshotCmd>(),
);
pub const KSU_IOCTL_GET_UID_POLICY_EVENT_FD: u32 =
    ioc(IOC_WRITE, b'K', 25, size_of::<KsuGetUidPolicyEventFdCmd>());

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KsuGetInfoCmd {
    pub version: u32,
    pub flags: u32,
    pub features: u32,
    pub uapi_version: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KsuUidGrantedRootCmd {
    pub uid: u32,
    pub granted: u8,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KsuGetManagerAppidCmd {
    pub appid: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct Capabilities {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RootProfile {
    pub uid: i32,
    pub gid: i32,
    pub groups_count: u32,
    pub groups: [i32; KSU_MAX_GROUPS],
    pub capabilities: Capabilities,
    pub selinux_domain: [u8; KSU_SELINUX_DOMAIN],
    pub namespaces: i32,
    pub flags: u64,
}

impl Default for RootProfile {
    fn default() -> Self {
        Self {
            uid: 0,
            gid: 0,
            groups_count: 0,
            groups: [0; KSU_MAX_GROUPS],
            capabilities: Capabilities::default(),
            selinux_domain: [0; KSU_SELINUX_DOMAIN],
            namespaces: KSU_NS_INHERITED,
            flags: FLAG_KSU_NO_NEW_PRIVS,
        }
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct NonRootProfile {
    pub umount_modules: bool,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RootProfileConfig {
    pub use_default: bool,
    pub template_name: [u8; KSU_MAX_PACKAGE_NAME],
    pub profile: RootProfile,
}

impl Default for RootProfileConfig {
    fn default() -> Self {
        Self {
            use_default: true,
            template_name: [0; KSU_MAX_PACKAGE_NAME],
            profile: RootProfile::default(),
        }
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct NonRootProfileConfig {
    pub use_default: bool,
    pub profile: NonRootProfile,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union AppProfileConfig {
    pub rp_config: RootProfileConfig,
    pub nrp_config: NonRootProfileConfig,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AppProfile {
    pub version: u32,
    pub key: [u8; KSU_MAX_PACKAGE_NAME],
    pub curr_uid: i32,
    pub allow_su: bool,
    pub config: AppProfileConfig,
}

impl Default for AppProfile {
    fn default() -> Self {
        // SAFETY: all-zero representation is valid for AppProfile (bool=0 is false).
        unsafe { std::mem::zeroed() }
    }
}

impl AppProfile {
    /// Build a default-root-granted profile matching KernelSU Manager's encoding
    /// when toggling "Superuser" on with default root profile settings.
    pub fn default_root_grant(key: &str, uid: i32) -> Result<Self> {
        let mut p = Self {
            version: KSU_APP_PROFILE_VER,
            curr_uid: uid,
            allow_su: true,
            ..Self::default()
        };
        p.set_key(key)?;
        p.apply_default_root_grant();
        Ok(p)
    }

    pub fn set_key(&mut self, key: &str) -> Result<()> {
        let bytes = key.as_bytes();
        if bytes.is_empty() || bytes.len() >= KSU_MAX_PACKAGE_NAME {
            bail!("invalid app_profile key length: {}", bytes.len());
        }
        self.key.fill(0);
        self.key[..bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    pub fn key_str(&self) -> &str {
        let end = self
            .key
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.key.len());
        std::str::from_utf8(&self.key[..end]).unwrap_or("")
    }

    /// Replace union payload with standard default root profile while preserving
    /// `version`, `key`, and `curr_uid`.
    pub fn apply_default_root_grant(&mut self) {
        self.version = KSU_APP_PROFILE_VER;
        self.allow_su = true;
        let mut selinux_domain = [0u8; KSU_SELINUX_DOMAIN];
        let dom = KSU_DEFAULT_SELINUX_DOMAIN.as_bytes();
        selinux_domain[..dom.len()].copy_from_slice(dom);
        let rp = RootProfileConfig {
            use_default: true,
            template_name: [0; KSU_MAX_PACKAGE_NAME],
            profile: RootProfile {
                uid: 0,
                gid: 0,
                groups_count: 0,
                capabilities: Capabilities::default(),
                selinux_domain,
                namespaces: KSU_NS_INHERITED,
                flags: FLAG_KSU_NO_NEW_PRIVS,
                ..RootProfile::default()
            },
        };
        self.config = AppProfileConfig { rp_config: rp };
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KsuGetAppProfileCmd {
    pub profile: AppProfile,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KsuSetAppProfileCmd {
    pub profile: AppProfile,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KsuUidPolicy {
    pub uid: u32,
    pub allow_su: u8,
    pub umount_modules: u8,
    pub reserved: u16,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KsuGetUidPolicySnapshotCmd {
    pub entries: u64,
    pub generation: u64,
    pub capacity: u32,
    pub count: u32,
    pub manager_appid: u32,
    pub default_umount_modules: u8,
    pub reserved: [u8; 3],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KsuGetUidPolicyEventFdCmd {
    pub generation: u64,
    pub flags: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KsuUidPolicyEvent {
    pub generation: u64,
}

#[derive(Debug, Clone)]
pub struct UidPolicySnapshot {
    pub generation: u64,
    pub manager_appid: u32,
    pub default_umount_modules: bool,
    pub entries: Vec<KsuUidPolicy>,
}

/// Returns true iff `uid` is an ordinary Android app UID (`userId * 100000 + [10000, 19999]`).
pub const fn is_ordinary_app_uid(uid: u32) -> bool {
    let app_id = uid % PER_USER_RANGE;
    app_id >= FIRST_APPLICATION_UID && app_id <= LAST_APPLICATION_UID
}

pub const fn uid_user_id(uid: u32) -> u32 {
    uid / PER_USER_RANGE
}

pub const fn uid_app_id(uid: u32) -> u32 {
    uid % PER_USER_RANGE
}

const DRIVER_FD_NAME: &str = "anon_inode:[ksu_driver]";

/// Scan `/proc/self/fd` for an already-installed `[ksu_driver]` descriptor
/// (e.g. installed by KernelSU's `setresuid` hook when switching to Manager UID).
pub fn scan_driver_fd() -> io::Result<Option<RawFd>> {
    for entry in fs::read_dir("/proc/self/fd")?.flatten() {
        let Ok(fd_num) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let link_path = format!("/proc/self/fd/{fd_num}");
        if let Ok(target) = fs::read_link(&link_path)
            && target.to_string_lossy() == DRIVER_FD_NAME
        {
            return Ok(Some(fd_num));
        }
    }
    Ok(None)
}

/// Request a fresh `[ksu_driver]` fd via KernelSU's `SYS_reboot` magic kprobe.
pub fn request_driver_fd_via_reboot() -> Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    unsafe {
        libc::syscall(
            libc::SYS_reboot,
            KSU_INSTALL_MAGIC1 as libc::c_ulong,
            KSU_INSTALL_MAGIC2 as libc::c_ulong,
            0 as libc::c_ulong,
            &mut fd as *mut libc::c_int,
        );
    }
    if fd < 0 {
        bail!("KernelSU driver fd installation via SYS_reboot magic failed (fd={fd})");
    }
    // SAFETY: KernelSU's `ksu_install_fd()` installed a new CLOEXEC fd into our fd table.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Safe wrapper around an open `[ksu_driver]` file descriptor.
pub struct KsuDriver {
    fd: OwnedFd,
}

impl KsuDriver {
    /// Open or claim a `[ksu_driver]` fd: prefers an existing fd installed in `/proc/self/fd`
    /// (duplicating it with `F_DUPFD_CLOEXEC` so ownership is clean), and falls back to the
    /// `SYS_reboot` magic kprobe.
    pub fn open() -> Result<Self> {
        if let Ok(Some(existing)) = scan_driver_fd() {
            let dup = unsafe { libc::fcntl(existing, libc::F_DUPFD_CLOEXEC, 0) };
            if dup >= 0 {
                return Ok(Self {
                    fd: unsafe { OwnedFd::from_raw_fd(dup) },
                });
            }
        }
        let fd = request_driver_fd_via_reboot()?;
        Ok(Self { fd })
    }

    pub fn from_raw_dup(raw: RawFd) -> Result<Self> {
        let dup = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error()).context("F_DUPFD_CLOEXEC on ksu_driver fd");
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(dup) },
        })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    fn ioctl_raw<T>(&self, cmd: u32, arg: *mut T) -> io::Result<i32> {
        #[cfg(target_env = "musl")]
        let req = cmd as libc::c_int;
        #[cfg(not(target_env = "musl"))]
        let req = cmd as libc::c_ulong;
        let ret = unsafe { libc::ioctl(self.fd.as_raw_fd(), req as _, arg) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret)
        }
    }

    pub fn get_info(&self) -> Result<KsuGetInfoCmd> {
        let mut cmd = KsuGetInfoCmd::default();
        if self.ioctl_raw(KSU_IOCTL_GET_INFO, &mut cmd).is_err() {
            self.ioctl_raw(KSU_IOCTL_GET_INFO_LEGACY, &mut cmd)
                .context("KSU_IOCTL_GET_INFO(_LEGACY)")?;
            cmd.uapi_version = 0;
        }
        Ok(cmd)
    }

    pub fn get_manager_appid(&self) -> Result<u32> {
        let mut cmd = KsuGetManagerAppidCmd::default();
        self.ioctl_raw(KSU_IOCTL_GET_MANAGER_APPID, &mut cmd)
            .context("KSU_IOCTL_GET_MANAGER_APPID")?;
        Ok(cmd.appid)
    }

    pub fn is_uid_granted_root(&self, uid: u32) -> Result<bool> {
        let mut cmd = KsuUidGrantedRootCmd { uid, granted: 0 };
        self.ioctl_raw(KSU_IOCTL_UID_GRANTED_ROOT, &mut cmd)
            .context("KSU_IOCTL_UID_GRANTED_ROOT")?;
        Ok(cmd.granted != 0)
    }

    /// Requires `is_manager()` (calling process UID % 100000 == manager appid).
    /// Returns `Ok(None)` if no profile exists (`ENOENT`).
    pub fn get_app_profile(&self, uid: i32) -> Result<Option<AppProfile>> {
        let mut cmd = KsuGetAppProfileCmd {
            profile: AppProfile {
                version: KSU_APP_PROFILE_VER,
                curr_uid: uid,
                ..AppProfile::default()
            },
        };
        match self.ioctl_raw(KSU_IOCTL_GET_APP_PROFILE, &mut cmd) {
            Ok(_) => Ok(Some(cmd.profile)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e).context("KSU_IOCTL_GET_APP_PROFILE"),
        }
    }

    /// Requires `is_manager()`.
    pub fn set_app_profile(&self, profile: &AppProfile) -> Result<()> {
        let mut cmd = KsuSetAppProfileCmd { profile: *profile };
        self.ioctl_raw(KSU_IOCTL_SET_APP_PROFILE, &mut cmd)
            .context("KSU_IOCTL_SET_APP_PROFILE")?;
        Ok(())
    }

    pub fn get_uid_policy_snapshot(&self) -> Result<UidPolicySnapshot> {
        let mut capacity: usize = 64;
        loop {
            let mut entries = vec![KsuUidPolicy::default(); capacity];
            let mut cmd = KsuGetUidPolicySnapshotCmd {
                entries: entries.as_mut_ptr() as u64,
                generation: 0,
                capacity: capacity as u32,
                count: 0,
                manager_appid: KSU_INVALID_APPID,
                default_umount_modules: 0,
                reserved: [0; 3],
            };
            match self.ioctl_raw(KSU_IOCTL_GET_UID_POLICY_SNAPSHOT, &mut cmd) {
                Ok(_) => {
                    entries.truncate(cmd.count as usize);
                    return Ok(UidPolicySnapshot {
                        generation: cmd.generation,
                        manager_appid: cmd.manager_appid,
                        default_umount_modules: cmd.default_umount_modules != 0,
                        entries,
                    });
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                    let needed = (cmd.count as usize).max(capacity.saturating_mul(2));
                    if needed > u16::MAX as usize + 16 {
                        bail!(
                            "uid policy snapshot count unreasonably large: {}",
                            cmd.count
                        );
                    }
                    capacity = needed;
                }
                Err(e) => return Err(e).context("KSU_IOCTL_GET_UID_POLICY_SNAPSHOT"),
            }
        }
    }

    pub fn get_uid_policy_event_fd(&self, generation: u64) -> Result<OwnedFd> {
        let mut cmd = KsuGetUidPolicyEventFdCmd {
            generation,
            flags: 0,
            reserved: 0,
        };
        let fd = self
            .ioctl_raw(KSU_IOCTL_GET_UID_POLICY_EVENT_FD, &mut cmd)
            .context("KSU_IOCTL_GET_UID_POLICY_EVENT_FD")?;
        if fd < 0 {
            bail!("KSU_IOCTL_GET_UID_POLICY_EVENT_FD returned invalid fd {fd}");
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

/// Package descriptor used for `pick_primary` (matching KernelSU Manager's `UidGroupUtils.kt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedUidPackage {
    pub package_name: String,
    pub shared_user_id: Option<String>,
    pub shared_user_label: i32,
}

const PREFERRED_PKG_BY_SUID: &[(&str, &str)] = &[
    ("android.uid.system", "android"),
    ("android.uid.phone", "com.android.phone"),
    ("android.uid.bluetooth", "com.android.bluetooth"),
    ("android.uid.nfc", "com.android.nfc"),
];

/// Selects the primary package key for a shared UID, matching KernelSU Manager's
/// `UidGroupUtils.kt#pickPrimary`.
///
/// Assumes `apps` is already sorted in caller's preferred fallback order (e.g. by label/name).
pub fn pick_primary(apps: &[SharedUidPackage]) -> Option<&SharedUidPackage> {
    if apps.is_empty() {
        return None;
    }

    let mut labeled: Vec<&SharedUidPackage> =
        apps.iter().filter(|a| a.shared_user_label != 0).collect();
    if !labeled.is_empty() {
        labeled.sort_by(|a, b| {
            a.package_name
                .len()
                .cmp(&b.package_name.len())
                .then_with(|| a.package_name.cmp(&b.package_name))
        });
        return labeled.first().copied();
    }

    let mut android_suids: Vec<&str> = apps
        .iter()
        .filter_map(|a| a.shared_user_id.as_deref())
        .filter(|s| s.starts_with("android.uid."))
        .collect();
    if android_suids.is_empty() {
        return apps.first();
    }
    android_suids.sort_unstable();
    let suid = android_suids[0];

    let mut group: Vec<&SharedUidPackage> = apps
        .iter()
        .filter(|a| a.shared_user_id.as_deref() == Some(suid))
        .collect();

    if let Some((_, preferred_pkg)) = PREFERRED_PKG_BY_SUID.iter().find(|(k, _)| *k == suid)
        && let Some(hit) = group.iter().find(|a| a.package_name == *preferred_pkg)
    {
        return Some(*hit);
    }

    group.sort_by(|a, b| {
        a.package_name
            .len()
            .cmp(&b.package_name.len())
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
    group.first().copied()
}

/// Parse `/data/system/packages.list` lines for packages matching a given appId (`uid % 100000`).
pub fn packages_for_appid_from_list(content: &str, app_id: u32) -> Vec<String> {
    let mut pkgs = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pkg), Some(uid_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let Ok(uid) = uid_str.parse::<u32>()
            && uid == app_id
        {
            pkgs.push(pkg.to_string());
        }
    }
    pkgs.sort();
    pkgs.dedup();
    pkgs
}

pub fn read_cstr_buf(buf: &[u8]) -> &str {
    CStr::from_bytes_until_nul(buf)
        .ok()
        .and_then(|c| c.to_str().ok())
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of};

    #[test]
    fn app_profile_abi_matches_kernelsu_v3_3_2() {
        assert_eq!(size_of::<RootProfile>(), 248);
        assert_eq!(align_of::<RootProfile>(), 8);
        assert_eq!(offset_of!(RootProfile, uid), 0);
        assert_eq!(offset_of!(RootProfile, gid), 4);
        assert_eq!(offset_of!(RootProfile, groups_count), 8);
        assert_eq!(offset_of!(RootProfile, groups), 12);
        assert_eq!(offset_of!(RootProfile, capabilities), 144);
        assert_eq!(offset_of!(RootProfile, selinux_domain), 168);
        assert_eq!(offset_of!(RootProfile, namespaces), 232);
        assert_eq!(offset_of!(RootProfile, flags), 240);

        assert_eq!(size_of::<RootProfileConfig>(), 512);
        assert_eq!(size_of::<AppProfile>(), 784);
        assert_eq!(offset_of!(AppProfile, version), 0);
        assert_eq!(offset_of!(AppProfile, key), 4);
        assert_eq!(offset_of!(AppProfile, curr_uid), 260);
        assert_eq!(offset_of!(AppProfile, allow_su), 264);
        assert_eq!(offset_of!(AppProfile, config), 272);

        assert_eq!(size_of::<KsuGetInfoCmd>(), 16);
        assert_eq!(size_of::<KsuGetUidPolicySnapshotCmd>(), 32);
        assert_eq!(size_of::<KsuGetUidPolicyEventFdCmd>(), 16);
        assert_eq!(size_of::<KsuUidPolicy>(), 8);
    }

    #[test]
    fn ioctl_numbers_match_uapi() {
        assert_eq!(KSU_IOCTL_GET_INFO, 0x8010_4b02);
        assert_eq!(KSU_IOCTL_GET_INFO_LEGACY, 0x8000_4b02);
        assert_eq!(KSU_IOCTL_UID_GRANTED_ROOT, 0xc000_4b08);
        assert_eq!(KSU_IOCTL_GET_MANAGER_APPID, 0x8000_4b0a);
        assert_eq!(KSU_IOCTL_GET_APP_PROFILE, 0xc000_4b0b);
        assert_eq!(KSU_IOCTL_SET_APP_PROFILE, 0x4000_4b0c);
        assert_eq!(KSU_IOCTL_GET_UID_POLICY_SNAPSHOT, 0xc020_4b18);
        assert_eq!(KSU_IOCTL_GET_UID_POLICY_EVENT_FD, 0x4010_4b19);
    }

    #[test]
    fn default_root_grant_encoding_is_valid() {
        let p = AppProfile::default_root_grant("com.example.app", 10123).unwrap();
        assert_eq!(p.version, KSU_APP_PROFILE_VER);
        assert_eq!(p.key_str(), "com.example.app");
        assert_eq!(p.curr_uid, 10123);
        assert!(p.allow_su);
        let rp = unsafe { p.config.rp_config };
        assert!(rp.use_default);
        assert_eq!(rp.template_name[0], 0);
        assert_eq!(rp.profile.uid, 0);
        assert_eq!(rp.profile.gid, 0);
        assert_eq!(rp.profile.groups_count, 0);
        assert_eq!(rp.profile.capabilities.effective, 0);
        assert_eq!(read_cstr_buf(&rp.profile.selinux_domain), "u:r:ksu:s0");
        assert_eq!(rp.profile.namespaces, KSU_NS_INHERITED);
        assert_eq!(rp.profile.flags, FLAG_KSU_NO_NEW_PRIVS);
    }

    #[test]
    fn pick_primary_matches_manager_rules() {
        let apps = vec![
            SharedUidPackage {
                package_name: "com.example.longer".into(),
                shared_user_id: Some("com.example.shared".into()),
                shared_user_label: 123,
            },
            SharedUidPackage {
                package_name: "com.example.a".into(),
                shared_user_id: Some("com.example.shared".into()),
                shared_user_label: 456,
            },
        ];
        assert_eq!(pick_primary(&apps).unwrap().package_name, "com.example.a");

        let sys_apps = vec![
            SharedUidPackage {
                package_name: "com.android.settings".into(),
                shared_user_id: Some("android.uid.system".into()),
                shared_user_label: 0,
            },
            SharedUidPackage {
                package_name: "android".into(),
                shared_user_id: Some("android.uid.system".into()),
                shared_user_label: 0,
            },
        ];
        assert_eq!(pick_primary(&sys_apps).unwrap().package_name, "android");
    }

    #[test]
    fn uid_range_checks() {
        assert!(!is_ordinary_app_uid(0));
        assert!(!is_ordinary_app_uid(1000));
        assert!(!is_ordinary_app_uid(2000));
        assert!(is_ordinary_app_uid(10000));
        assert!(is_ordinary_app_uid(10123));
        assert!(is_ordinary_app_uid(19999));
        assert!(!is_ordinary_app_uid(99000));
        assert!(is_ordinary_app_uid(1010123)); // user 10, appId 10123
        assert_eq!(uid_user_id(1010123), 10);
        assert_eq!(uid_app_id(1010123), 10123);
    }
}
